//! Internal admission and scheduling policies. These are not protocol limits.
//! Keep independent scopes named separately, even when their defaults coincide.
use std::time::Duration;

/// Reactor CLI range; one extra metrics slot belongs to non-reactor threads.
pub const MAX_REACTORS: usize = 16;
pub const DEFAULT_REACTORS: usize = 4;
/// Reused scratch space per TCP/TLS stream. Frame size is governed by the decoder budget.
pub const TCP_READ_BYTES: usize = 16 * 1024;
pub const MAX_SESSIONS: usize = 128;
/// Inbound network adapter sessions (UDP endpoints, TCP/TLS peer connections, DTLS peer sessions).
/// Independent of `MAX_SESSIONS` so remote peers cannot exhaust local application admission.
/// Sized to accommodate up to 8 full 64-connection TCP/TLS endpoints (or mixed UDP/DTLS/TCP endpoints).
pub const MAX_NETWORK_SESSIONS: usize = 512;
/// Reserved diagnostic observer connection & snapshot slots (isolated from app sessions).
pub const OBSERVER_SLOTS: usize = 2;
/// Concurrent in-flight snapshot builds/writes across attached application sessions.
/// Kept independent of `OBSERVER_SLOTS` so slow app sessions can never starve `someipxctl status`.
pub const APP_SNAPSHOT_SLOTS: usize = 16;
pub const MAX_DISCOVERED_SERVICES: usize = 4096;
/// Byte ceiling for metadata entries stored in the runtime resource registry.
/// Easily accommodates tens of thousands of entries while bounding zero-payload floods.
pub const REGISTRY_MEMORY_BYTES: usize = 32 * 1024 * 1024;
/// Shared byte ceiling for centralized calls (metadata and requests) and queued publications.
pub const CENTRALIZED_CALLS_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// Maximum outstanding timeout-triggered callback probes retained per application.
pub const CALLBACK_PROBE_HISTORY: usize = 128;
/// Maximum concurrent outbound requests queued/in-flight per network peer actor.
pub const OUTBOUND_PENDING_CALLS: usize = 128;
/// Physical IPC streams, including half-attached clients (two per logical session).
pub const MAX_IPC_CONNECTIONS: usize = MAX_SESSIONS * 2;
pub const WORKER_INBOX_ITEMS: usize = 128;
pub const CONFIG_INBOX_ITEMS: usize = 256;
pub const SESSION_QUEUE_ITEMS: usize = 128;
pub const DIAGNOSTIC_OBJECTS: usize = 256;
pub const DIAGNOSTIC_TEXT_CHARS: usize = 128;
pub const DIAGNOSTIC_BYTES: usize = 512 * 1024;
/// Shared queued outbound bytes per connection/actor, not a message-size cap.
pub const NETWORK_QUEUE_BYTES: usize = 8 * 1024 * 1024;
pub const NETWORK_WRITER_ITEMS: usize = 128;
/// Maximum records sent synchronously before a TP writer yields its reactor.
pub const NETWORK_DATAGRAM_BURST: usize = 24;
/// Maximum queued network event publications popped per runtime lock acquisition.
pub const NETWORK_PUBLICATION_BATCH: usize = 32;
/// Soft byte ceiling per dequeued network publication batch so staging in
/// `event_bridge` stays bounded while always admitting at least one oversized TP item.
pub const NETWORK_PUBLICATION_BATCH_BYTES: usize = 1024 * 1024;
pub const REMOTE_CONCURRENT_CALLS: usize = 32;
pub const UDP_PEERS: usize = 128;
pub const UDP_PENDING_ROUTES: usize = 1024;
pub const TP_RECEIVER_BYTES: usize = 4 * 1024 * 1024;
pub const TP_RECEIVER_SESSIONS: usize = 128;
pub const DISCOVERY_ITEMS: usize = 1024;

pub const RUNTIME_TICK: Duration = Duration::from_millis(10);
pub const INTERFACE_POLL: Duration = Duration::from_millis(50);
pub const NETWORK_RECONCILE: Duration = Duration::from_millis(50);
pub const DISCOVERY_STEP: Duration = Duration::from_millis(20);
pub const REMOTE_RECONCILE: Duration = Duration::from_millis(100);
pub const DIAGNOSTIC_INTERVAL: Duration = Duration::from_secs(1);
/// A stale reactor makes core readiness false; this is not the D10 link deadline.
pub const HEALTH_STALE_AFTER: Duration = Duration::from_secs(2);
/// One common deadline for all tasks on a reactor, rather than one per task.
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(6);
pub const IPC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const IPC_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
pub const LOCAL_COMMAND_TIMEOUT: Duration = Duration::from_secs(1);
pub const NETWORK_WRITE_TIMEOUT: Duration = Duration::from_secs(1);
pub const SD_CLOSE_TIMEOUT: Duration = Duration::from_millis(100);
pub const LOG_FLUSH_TIMEOUT: Duration = Duration::from_secs(1);
/// Engineering quarantine, pending deployment-specific maximum packet lifetime audit.
pub const UDP_RETIRED_LIFETIME: Duration = Duration::from_secs(120);
/// Minimum quarantine before a released datagram (UDP/DTLS) Client ID can be reused.
/// Matches `UDP_RETIRED_LIFETIME` so late responses cannot collide with a new lease.
pub const DATAGRAM_CLIENT_ID_QUARANTINE: Duration = UDP_RETIRED_LIFETIME;
pub const UDP_RETIRED_SOCKETS: usize = 8;

pub const OUTBOUND_QUEUE_ITEMS: usize = 128;
pub const OUTBOUND_EXPIRY_TICK: Duration = Duration::from_millis(100);
/// Idle read ceiling; active requests retain their own earlier deadlines.
pub const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
pub const EVENT_TP_BYTES: usize = 2 * 1024 * 1024;
pub const EVENT_TP_SESSIONS: usize = 32;
pub const EVENT_RECEIVERS: usize = 128;
pub const EVENT_CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
