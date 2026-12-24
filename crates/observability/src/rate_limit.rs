//! Lock-free configurable token-bucket rate limiters for high-frequency fault logging.
//!
//! Two process-wide profiles keep burst visibility high while capping sustained storms:
//! - `protocol`: control/SD/handshake/TP/E2E faults (default `20/500ms`: 20-event burst, 2/s steady)
//! - `data`: packet/frame hot-path faults (default `10/1000ms`: 10-event burst, 1/s steady)
//!
//! Both profiles can be configured via `[logging].rate_limit` / `[sdk.logging].rate_limit`,
//! `SOMEIPX_LOG_RATE_LIMIT`, `someipxctl log rate-limit`, or the Rust/C SDK APIs without restart.

use serde::Serialize;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};

pub const LOG_RATE_LIMIT_ENV: &str = "SOMEIPX_LOG_RATE_LIMIT";
pub const MAX_BURST: u32 = 10_000;
pub const MAX_REFILL_MS: u32 = 60_000;

const UNINIT_RULE: u64 = u64::MAX;

/// Token-bucket parameters for one rate-limit profile.
///
/// `burst == 0` disables rate limiting (every event is emitted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimitRule {
    pub burst: u32,
    pub refill_ms: u32,
}

impl RateLimitRule {
    pub const OFF: Self = Self {
        burst: 0,
        refill_ms: 0,
    };
    pub const DEFAULT_PROTOCOL: Self = Self {
        burst: 20,
        refill_ms: 500,
    };
    pub const DEFAULT_DATA_PATH: Self = Self {
        burst: 10,
        refill_ms: 1000,
    };

    pub const fn new(burst: u32, refill_ms: u32) -> Self {
        Self { burst, refill_ms }
    }

    pub const fn is_off(self) -> bool {
        self.burst == 0
    }

    pub fn validate(self) -> io::Result<()> {
        if self.burst == 0 {
            if self.refill_ms != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "disabled rate limit must have refill_ms == 0",
                ));
            }
            return Ok(());
        }
        if self.burst > MAX_BURST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("log rate-limit burst must be 1..={MAX_BURST}"),
            ));
        }
        if !(1..=MAX_REFILL_MS).contains(&self.refill_ms) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("log rate-limit refill interval must be 1..={MAX_REFILL_MS}ms"),
            ));
        }
        Ok(())
    }

    pub fn parse(raw: &str) -> io::Result<Self> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("off") || s.eq_ignore_ascii_case("none") || s == "0" {
            return Ok(Self::OFF);
        }
        let (burst_str, interval_str) = s.split_once('/').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid log rate-limit rule {raw:?}; expected off or BURST/INTERVAL (e.g. 20/500ms or 10/1s)"),
            )
        })?;
        let burst = burst_str.trim().parse::<u32>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid burst in log rate-limit rule {raw:?}"),
            )
        })?;
        if burst == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "burst must be >= 1 (use 'off' to disable rate limiting)",
            ));
        }
        let iv = interval_str.trim();
        let refill_ms = if let Some(ms) = iv.strip_suffix("ms") {
            ms.trim().parse::<u32>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid millisecond interval in {raw:?}"),
                )
            })?
        } else if let Some(secs) = iv.strip_suffix('s') {
            let secs = secs.trim().parse::<u32>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid second interval in {raw:?}"),
                )
            })?;
            secs.checked_mul(1000).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("interval overflow in {raw:?}"),
                )
            })?
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("interval in {raw:?} must end with 'ms' or 's'"),
            ));
        };
        let rule = Self { burst, refill_ms };
        rule.validate()?;
        Ok(rule)
    }

    fn pack(self) -> u64 {
        (u64::from(self.burst) << 32) | u64::from(self.refill_ms)
    }

    fn unpack(raw: u64) -> Self {
        Self {
            burst: (raw >> 32) as u32,
            refill_ms: raw as u32,
        }
    }
}

impl fmt::Display for RateLimitRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.burst == 0 {
            f.write_str("off")
        } else {
            write!(f, "{}/{}ms", self.burst, self.refill_ms)
        }
    }
}

/// Process-wide rate-limit configuration for protocol and data-path fault logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimitConfig {
    pub protocol: RateLimitRule,
    pub data_path: RateLimitRule,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            protocol: RateLimitRule::DEFAULT_PROTOCOL,
            data_path: RateLimitRule::DEFAULT_DATA_PATH,
        }
    }
}

impl RateLimitConfig {
    pub const OFF: Self = Self {
        protocol: RateLimitRule::OFF,
        data_path: RateLimitRule::OFF,
    };

    pub fn validate(self) -> io::Result<()> {
        self.protocol.validate()?;
        self.data_path.validate()?;
        Ok(())
    }

    /// Parse a compact specification string:
    /// - `"off"` / `"none"` / `"0"`: disable both profiles
    /// - `"default"`: restore built-in defaults (`protocol=20/500ms,data=10/1000ms`)
    /// - `"20/500ms"` or `"10/1s"`: apply one rule to both profiles
    /// - `"protocol=20/500ms,data=10/1s"` (or single `"protocol=off"` / `"data=30/250ms"`):
    ///   override selected profiles while keeping defaults for omitted profiles
    pub fn parse_spec(spec: &str) -> io::Result<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "log rate-limit specification cannot be empty",
            ));
        }
        if trimmed.eq_ignore_ascii_case("default") {
            return Ok(Self::default());
        }
        if trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed == "0"
        {
            return Ok(Self::OFF);
        }
        if !trimmed.contains('=') && !trimmed.contains(',') {
            let rule = RateLimitRule::parse(trimmed)?;
            return Ok(Self {
                protocol: rule,
                data_path: rule,
            });
        }
        let mut cfg = Self::default();
        let mut seen_protocol = false;
        let mut seen_data = false;
        for part in trimmed.split(',') {
            let token = part.trim();
            if token.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty entry in log rate-limit specification",
                ));
            }
            let (name, val) = token.split_once('=').ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("expected profile=RULE in {token:?} (profiles: protocol, data)"),
                )
            })?;
            let rule = RateLimitRule::parse(val)?;
            match name.trim() {
                "protocol" => {
                    if seen_protocol {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "duplicate 'protocol' entry in log rate-limit specification",
                        ));
                    }
                    seen_protocol = true;
                    cfg.protocol = rule;
                }
                "data" | "data_path" => {
                    if seen_data {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "duplicate 'data' entry in log rate-limit specification",
                        ));
                    }
                    seen_data = true;
                    cfg.data_path = rule;
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "unknown log rate-limit profile {other:?}; expected protocol or data"
                        ),
                    ));
                }
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_env() -> Self {
        match std::env::var(LOG_RATE_LIMIT_ENV) {
            Ok(spec) if !spec.trim().is_empty() => Self::parse_spec(&spec).unwrap_or_default(),
            _ => Self::default(),
        }
    }

    pub fn snapshot(self) -> RateLimitSnapshot {
        RateLimitSnapshot {
            protocol: self.protocol.to_string(),
            data: self.data_path.to_string(),
        }
    }
}

impl fmt::Display for RateLimitConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "protocol={},data={}", self.protocol, self.data_path)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RateLimitSnapshot {
    pub protocol: String,
    pub data: String,
}

static PROTOCOL_RULE: AtomicU64 = AtomicU64::new(UNINIT_RULE);
static DATA_PATH_RULE: AtomicU64 = AtomicU64::new(UNINIT_RULE);

fn ensure_global_initialized() -> RateLimitConfig {
    let p = PROTOCOL_RULE.load(Ordering::Relaxed);
    let d = DATA_PATH_RULE.load(Ordering::Relaxed);
    if p != UNINIT_RULE && d != UNINIT_RULE {
        return RateLimitConfig {
            protocol: RateLimitRule::unpack(p),
            data_path: RateLimitRule::unpack(d),
        };
    }
    let env_cfg = RateLimitConfig::from_env();
    let _ = PROTOCOL_RULE.compare_exchange(
        UNINIT_RULE,
        env_cfg.protocol.pack(),
        Ordering::AcqRel,
        Ordering::Relaxed,
    );
    let _ = DATA_PATH_RULE.compare_exchange(
        UNINIT_RULE,
        env_cfg.data_path.pack(),
        Ordering::AcqRel,
        Ordering::Relaxed,
    );
    RateLimitConfig {
        protocol: RateLimitRule::unpack(PROTOCOL_RULE.load(Ordering::Acquire)),
        data_path: RateLimitRule::unpack(DATA_PATH_RULE.load(Ordering::Acquire)),
    }
}

/// Update the process-wide log rate-limit configuration immediately.
pub fn set_rate_limit(config: RateLimitConfig) -> io::Result<()> {
    config.validate()?;
    PROTOCOL_RULE.store(config.protocol.pack(), Ordering::Release);
    DATA_PATH_RULE.store(config.data_path.pack(), Ordering::Release);
    Ok(())
}

/// Parse and apply a process-wide log rate-limit specification string.
pub fn set_rate_limit_spec(spec: &str) -> io::Result<RateLimitConfig> {
    let cfg = RateLimitConfig::parse_spec(spec)?;
    set_rate_limit(cfg)?;
    Ok(cfg)
}

/// Read the active process-wide log rate-limit configuration.
pub fn rate_limit() -> RateLimitConfig {
    ensure_global_initialized()
}

#[derive(Clone, Copy)]
enum RuleSource {
    Protocol,
    DataPath,
    Fixed(RateLimitRule),
}

impl RuleSource {
    #[inline]
    fn current(self) -> RateLimitRule {
        match self {
            Self::Protocol => {
                let raw = PROTOCOL_RULE.load(Ordering::Relaxed);
                if raw != UNINIT_RULE {
                    RateLimitRule::unpack(raw)
                } else {
                    ensure_global_initialized().protocol
                }
            }
            Self::DataPath => {
                let raw = DATA_PATH_RULE.load(Ordering::Relaxed);
                if raw != UNINIT_RULE {
                    RateLimitRule::unpack(raw)
                } else {
                    ensure_global_initialized().data_path
                }
            }
            Self::Fixed(rule) => rule,
        }
    }
}

/// Lock-free continuous token-bucket slot.
///
/// `state` packs `(last_ms_plus_1: 48 bits << 16) | (tokens: 16 bits)`.
/// Value `0` is the uninitialized sentinel representing a full bucket.
struct Slot {
    state: AtomicU64,
    suppressed: AtomicU64,
}

impl Slot {
    const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
        }
    }

    #[inline]
    fn check(&self, rule: RateLimitRule, now_ms: u64) -> Option<u64> {
        if rule.burst == 0 {
            return Some(self.suppressed.swap(0, Ordering::Relaxed));
        }
        let burst = rule.burst.min(MAX_BURST);
        let refill_ms = u64::from(rule.refill_ms.max(1));
        loop {
            let cur = self.state.load(Ordering::Relaxed);
            let (tokens, base_ms) = if cur == 0 {
                (burst, now_ms)
            } else {
                let last_ms = (cur >> 16).saturating_sub(1);
                let avail = (cur & 0xFFFF) as u32;
                let elapsed = now_ms.saturating_sub(last_ms);
                let added = (elapsed / refill_ms).min(u64::from(burst)) as u32;
                let tokens = avail.saturating_add(added).min(burst);
                let base_ms = if tokens == burst {
                    now_ms
                } else {
                    last_ms.saturating_add(u64::from(added) * refill_ms)
                };
                (tokens, base_ms)
            };
            if tokens == 0 {
                self.suppressed.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            let packed_ts = base_ms.saturating_add(1) & 0x0000_FFFF_FFFF_FFFF;
            let next = (packed_ts << 16) | u64::from(tokens - 1);
            if self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return Some(self.suppressed.swap(0, Ordering::Relaxed));
            }
        }
    }
}

/// Lock-free token-bucket rate limiter backed by node-wide monotonic time.
pub struct RateLimiter {
    source: RuleSource,
    slot: Slot,
}

impl RateLimiter {
    /// Control/protocol fault profile (default: burst=20, refill=500ms / 2 per sec).
    pub const fn protocol() -> Self {
        Self {
            source: RuleSource::Protocol,
            slot: Slot::new(),
        }
    }

    /// Data-path/packet hot-path fault profile (default: burst=10, refill=1000ms / 1 per sec).
    pub const fn data_path() -> Self {
        Self {
            source: RuleSource::DataPath,
            slot: Slot::new(),
        }
    }

    /// Fixed-rule rate limiter (isolated from process-wide overrides; useful in tests).
    pub const fn with_rule(rule: RateLimitRule) -> Self {
        Self {
            source: RuleSource::Fixed(rule),
            slot: Slot::new(),
        }
    }

    /// Check whether an event should be emitted now.
    ///
    /// Returns `Some(suppressed)` when allowed, or `None` when suppressed.
    #[inline]
    pub fn check(&self) -> Option<u64> {
        self.check_at(crate::monotonic_ms())
    }

    #[inline]
    pub fn check_at(&self, now_ms: u64) -> Option<u64> {
        self.slot.check(self.source.current(), now_ms)
    }
}

/// Fixed-size array of independent token-bucket rate limiters keyed by slot index.
pub struct KeyedRateLimiter<const N: usize> {
    source: RuleSource,
    slots: [Slot; N],
}

impl<const N: usize> KeyedRateLimiter<N> {
    /// Control/protocol fault profile (default: burst=20, refill=500ms / 2 per sec).
    pub const fn protocol() -> Self {
        Self {
            source: RuleSource::Protocol,
            slots: [const { Slot::new() }; N],
        }
    }

    /// Data-path/packet hot-path fault profile (default: burst=10, refill=1000ms / 1 per sec).
    pub const fn data_path() -> Self {
        Self {
            source: RuleSource::DataPath,
            slots: [const { Slot::new() }; N],
        }
    }

    /// Fixed-rule keyed rate limiter (isolated from process-wide overrides).
    pub const fn with_rule(rule: RateLimitRule) -> Self {
        Self {
            source: RuleSource::Fixed(rule),
            slots: [const { Slot::new() }; N],
        }
    }

    #[inline]
    pub fn check(&self, slot: usize) -> Option<u64> {
        self.check_at(slot, crate::monotonic_ms())
    }

    #[inline]
    pub fn check_at(&self, slot: usize, now_ms: u64) -> Option<u64> {
        let idx = if slot < N { slot } else { N - 1 };
        self.slots[idx].check(self.source.current(), now_ms)
    }
}

/// Helper that formats `" suppressed=N"` when `N > 0`, and empty otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suppressed(pub u64);

impl fmt::Display for Suppressed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 > 0 {
            write!(f, " suppressed={}", self.0)
        } else {
            Ok(())
        }
    }
}
