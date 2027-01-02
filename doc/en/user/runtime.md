# Runtime & Troubleshooting

English | [简体中文](../../user/runtime.md)

[User Manual](README.md) · [CLI Reference](cli.md) · [Configuration Reference](configuration.md) · [Application API](api.md)

This guide is for system integrators and test engineers covering `someipxd` startup options, runtime behavior, log inspection, and troubleshooting common communication issues.

Run the commands below from the SDK package root; tools live in `bin/` and do not need to be on `PATH`.

---

## Starting and Managing the Daemon

`someipxd` is the resident process owning node network I/O and protocol state. Structured logs go to `stderr` by default (ideal for system log collectors and foreground debugging); configure `[logging]` in the unified deployment TOML for file rotation, filtering, or custom rate limits (see [logging configuration](configuration.md#node-wide-logging-configuration)).

```sh
# Basic startup command
bin/someipxd --socket /tmp/someipxd.sock --workers 4 \
  --config examples/sdk-example.toml
```

On Linux, change `interface = "lo0"` to `"lo"` in the example config or use the temporary config generated in the [Quick Start](quickstart.md). On target ECU deployments, pass absolute paths to `--config`.

### Startup CLI Options

| Flag | Description | Default / Limits |
| --- | --- | --- |
| `--socket PATH` | Unix socket path for SDK and CLI connections (place in a restricted directory such as `0750`/`0700`) | `/tmp/someipxd.sock`, mode `0600` |
| `--socket-mode MODE` | Octal permissions for the Unix socket (`0600..0777`, preserving owner rw) | `0600` |
| `--socket-group GROUP` | Unix group (numeric GID or name) for the socket to allow cross-UID access | Unchanged |
| `--admin-socket PATH` | Optional dedicated admin Unix socket (fixed `0600` for `root` or same-UID admin processes); when set, admin writes are rejected on `--socket`; delegate to non-root different-UID processes via `--socket` + `--admin-uid` | Disabled; must differ from `--socket` |
| `--admin-uid UID` | Allowed caller UID for `security reload`, `domain pause/resume`, `log level/rate-limit/reset`, and `trace --include-direct` (repeatable) | Daemon effective UID only |
| `--lock-platform-config` | Lock platform-level config: `domains` and `security_profiles` may only come from startup `--config`; apps may still submit `services`/`remote_services` referencing preloaded names | Off by default |
| `--config FILE` | TOML config file to load (repeatable; merged atomically) | Repeatable; any validation failure rejects the whole load |
| `--workers N` | Network I/O and protocol worker thread count | `min(CPU cores, 4)`, range 1–16 |
| `--allow-unconfigured` | Allow applications without pre-declared config (local dev/debug only) | Off by default; unconfigured apps may only run diagnostics |

### Local Direct Transport for Methods and Events
<a id="local-direct-transport-for-methods-and-events"></a>

macOS and Linux automatically enable local direct transport with no extra configuration or CLI flags. For single-provider local services, ordinary Request-Response (RR) methods, Fire-and-Forget (FF) methods, and subscribed events (including E2E-protected members) flow directly between local SDKs over daemon-brokered Unix `socketpair` channels. Fields, multi-application collaborative services, and remote traffic continue through the daemon. Windows and QNX do not support this path and fall back to centralized forwarding automatically.

Success on a direct FF call or event publish means the SDK accepted the send task; it does not guarantee the peer callback has already executed. If a local direct subscriber's send queue or byte budget is exhausted, the publisher receives `ResourceExhausted`, and **the SDK does not fall back to the daemon to redeliver that event to the congested direct subscriber** (other direct subscribers and centralized/remote subscribers still receive it normally). Because some subscribers may already have received the notification, avoid blind retries.

Check `direct.active_grants` (active daemon-issued direct grants) and `direct.centralized_calls_forwarded` via `someipxctl --socket /tmp/someipxd.sock status`. Applications can inspect the active route of a specific method or subscribed event via symmetric query APIs:
- **Rust**: `Application::method_path(&token, method)` and `Application::event_path(&token, event)` (returning `Centralized`, `DirectOnline`, or `Unavailable` paired with `UnavailableReason`);
- **C99**: `sx_app_method_path` (`sx_method_path_status`) and `sx_app_event_path` (`sx_event_path_status`, `sx_event_route`);
- **C++17 (`include/someipx.hpp`)**: `ServiceToken::method_path(method)` and `ServiceToken::event_path(event)`.

Unsubscribed events (or events immediately after `unsubscribe`) detach local direct event grants and report `Unavailable` (`NotSubscribed`), while subscriptions still awaiting activation report `SubscriptionInactive`; Field notifiers, collaborative services, and remote subscriptions report `Centralized`.

When the control connection drops, the SDK closes direct channels and fails in-flight calls. After reconnecting, rediscover the service and acquire a new token; verify application state before retrying calls that may already have executed.

### Graceful Shutdown and Crash Recovery
- **Readiness and liveness watchdog (`NOTIFY_SOCKET` / `WATCHDOG_USEC`)**: On Unix, when `NOTIFY_SOCKET` points to a local datagram socket (filesystem path or Linux/Android `@abstract` namespace), `someipxd` automatically sends `READY=1` once config loading, socket binding, and IPC listening are live and `STOPPING=1` when initiating shutdown—with no `libsystemd` dependency, ready for `systemd` `Type=notify` or upper execution managers. When `WATCHDOG_USEC > 0` (with `WATCHDOG_PID` unset or matching the current PID), the daemon checks its health every `max(WATCHDOG_USEC / 2, 10 ms)` and sends `WATCHDOG=1` only while not shutting down, all critical tasks are `Running`, and every reactor thread's liveness timestamp is current; any task failure or stale reactor stops `WATCHDOG=1` immediately.
- **Graceful stop**: Press `Ctrl-C` in the foreground or send `SIGINT` / `SIGTERM`. The daemon runs an orderly teardown:
  1. Stops accepting new network and IPC connections;
  2. Broadcasts StopOffer announcements on the network;
  3. Releases sockets and worker pools;
  4. Flushes log output buffers;
  5. Removes the Unix socket file and exits with code `0`.
- **Crash recovery**: If a power loss or `SIGKILL` leaves a stale socket file behind, verify no old instance is running (`ps aux | grep someipxd`) before removing the stale socket and restarting.
- **Online certificate/CRL rotation**: After updating certificate or CRL files, send `SIGHUP` to `someipxd` or run `someipxctl --socket <admin-or-ipc-path> security reload`. On success, `context_generation` increments and existing active TLS/DTLS connections are reset and rebuilt under the new context; only on failure does reload roll back atomically without disrupting existing contexts or in-flight connections.
- **Per-domain pause/resume**: Use `someipxctl --socket <admin-or-ipc-path> domain pause <DOMAIN>` and `domain resume <DOMAIN>` for upper-layer state management integration. Pausing waits until the domain's SD worker flushes `StopOffer` and `StopSubscribe` without disturbing sibling domains. When `--admin-socket` is configured, these write commands are accepted only on `--admin-socket` and enforced against `--admin-uid`. Place `--socket` and `--admin-socket` inside a controlled-permission directory (such as `0750` or `0700`) so the bind-to-chmod window is never exposed to untrusted local users.

---

## Troubleshooting by Symptom
<a id="troubleshooting-by-symptom"></a>

### 1. Application Cannot Connect to Daemon (`Connection Refused` / `Not Found`)
- **Step 1**: Verify the daemon is running: `pgrep -l someipxd`.
- **Step 2**: Confirm both sides use the exact same socket path (default `/tmp/someipxd.sock`).
- **Step 3**: Check socket file permissions (by default accessible only to the daemon's user or `root`).
- **Step 4**: Ensure the parent directory exists and is writable.

### 2. Service Registered, but Invisible or Uncallable Externally
- **Check All-or-Nothing completeness**: Confirm that:
  - Every declared Method has a registered handler;
  - Every declared Field has Getter/Setter/Notifier registered and an initial value set;
  - Missing even one method prevents the daemon from broadcasting Offer.
- **Check domain endpoints and NIC status**: Inspect `diagnostics.domains` in `someipxctl status` to confirm the interface (e.g., `eth0`) is online and bound to the expected IP/port.
- **Check version contracts**: Verify the consumer's required `major` and minimum `minor` match the provider.

### 3. Subscribed to Events, but No Notifications Arrive
- **Check Eventgroup mapping**: Confirm the Event ID belongs to an Eventgroup in the config.
- **Check `SubscriptionStatus` callbacks**:
  - `PendingAck`: Subscribe was sent and awaits peer ACK; check local packet filters (`iptables`/`nftables`), VLAN configuration, or Ethernet switch ACLs on unicast UDP/TCP ports.
  - `Active`: Peer acknowledged the subscription; check whether the provider is actually calling `publish_event`.
- **Check multicast**: For multicast events, verify the NIC has the `MULTICAST` flag and switches handle IGMP snooping properly.

### 4. Data Loss / Gap Alerts Triggered
- **Symptom**: The application's data-loss callback fires.
- **Cause**: Consumer callbacks are running too slowly, causing SDK callback queues to hit capacity and drop incoming items protectively.
- **Fix**: Audit consumer callbacks for blocking I/O or heavy compute; offload expensive work to your own thread pool.

### 5. TLS / DTLS Handshake Failures
- **Check certificates**: Inspect validity dates and subjects with `openssl x509 -in cert.pem -text -noout`.
- **Check `server_name`**: Must match the peer certificate's CN or SAN exactly.
- **Check file permissions**: Certificate and key files must be readable by the daemon user. Note: **handshake failures abort the connection and never fall back to plaintext**.

<a id="udp-socket-diagnostics"></a>
### 6. Small UDP Works, but Large Payloads or Concurrent Calls Time Out

A 64 KiB payload splits into ~48 SOME/IP-TP segments; losing any single segment prevents delivery of the entire message. Check daemon TP stats and kernel UDP drop counters first instead of only raising timeouts:

```sh
# 1. Inspect cumulative TP reassembly failure counters and recent failures
bin/someipxctl status | jq '.Ok.Snapshot.value.connections.active[] | select(has("udp_buffers")) | {id, domain, role, local, peer, state, error_kind, datagram_retained_bytes, udp_buffers, udp_socket_drops}'
bin/someipxctl status | jq '.Ok.Snapshot.value.connections | {tp: {tp_timeouts: .metrics.tp_timeouts, tp_session_superseded: .metrics.tp_session_superseded, tp_resource_rejections: .metrics.tp_resource_rejections, tp_invalid_segments: .metrics.tp_invalid_segments}, recent_tp_failures}'

# 2. On Linux, check kernel UDP receive/send buffer drops and per-socket queues
nstat -az UdpRcvbufErrors UdpSndbufErrors
ss -u -a -m -p
```

For an outbound UDP association, `ready` means the local receiver has registered the socket. Peer availability must be checked separately. If registration fails or times out, check `error_kind` and `connections.health.affected`. A successful retry clears the corresponding fault.

For UDP/DTLS application sockets, `udp_buffers` contains the requested sizes (`receive_requested_bytes`, `send_requested_bytes`) and raw kernel readings (`receive_actual_bytes`, `send_actual_bytes`). Linux doubles the accepted request for accounting, so a 2 MiB reading satisfies a 1 MiB request. If `receive_limited` or `send_limited` is true, the daemon logs a rate-limited `network.udp` warning with `event=buffer_limited`. Check `net.core.rmem_max` or `net.core.wmem_max` respectively. Readback failure leaves `udp_buffers` null and allows communication to continue.

On Linux, `udp_socket_drops` counts kernel receive drops over the socket lifetime. Compare samples from the same socket. The 32-bit counter can wrap and starts over on socket creation. Avoid summing entries sharing a socket. Unsupported or unreadable counters return `null`. An increase alone cannot establish queue overflow or count lost TP messages.

Combine these with `network.tp` warnings in the daemon logs across four categories:

1. **Kernel receive buffer drops**: Growing `UdpRcvbufErrors` means short bursts exceed socket queue capacity. The daemon requests 1 MiB send/receive buffers for UDP endpoints by default (clamped by OS limits). On Linux, check `net.core.rmem_max` and raise `udp_receive_bytes` under `[domains.socket_buffers]` (e.g., `4194304` for 4 MiB under heavy concurrent bursts; see the [Configuration Reference](configuration.md)).
2. **Cross-session segment overlap (`tp_session_superseded`)**: No kernel drops, but `network.tp` logs adjacent `session_id` values superseding one another on the same peer and method. Per `PRS_SOMEIP_00742` and `PRS_SOMEIP_00750`, only the latest active reassembly session is retained per source/client/method. This typically occurs when one client sends overlapping concurrent large UDP calls to the same method or when multi-path switching reorders high-rate large events. Reduce per-method large-UDP concurrency, inspect network devices, or switch to TCP.
3. **Reassembly timeouts (`tp_timeouts`)**: Partial segments arrived without completing before expiry (sender stopped mid-message or silent link drop). Check packet loss and `[domains].tp_reassembly_timeout_ms`.
4. **Reassembly budget rejections (`tp_resource_rejections`)**: Concurrent in-flight large messages or retained bytes hit the reassembly limit. For sockets reporting `datagram_retained_bytes`, this value includes reserved TP buffer capacity, bookkeeping and retained payloads.

If several subscriptions on the same SDK session stop together, compare `metrics.session_queue_failure` before and after the incident. Match `daemon.session_queue` and `runtime.delivery` logs by session. A disconnect with `queue_bytes_exhausted` means the daemon could not enqueue another delivery for that session. Check IPC and application consumption. The counter counts failed enqueue attempts, not missing notifications.

Larger buffers absorb short bursts only; when sustained load exceeds link or CPU capacity, lower publish rate, concurrency, or fan-out, or use TCP for reliable large-payload delivery.

### 7. `writer_history_exhausted` Appears in Daemon Logs
- **Symptom**: On a long-lived connection, the daemon logs `writer_history_exhausted`, then closes and rebuilds the connection.
- **Cause**: That gateway writer's service-takeover history reached its bounded capacity (4,096 keys or 128 KiB of domain names), so the daemon retires the older connection to reclaim the history table and keep memory bounded.
- **Action**: After reconnection, verify connection readiness and active event subscriptions via `someipxctl status` or application callbacks.

---

## Capacity and Resource Limits

Every internal buffer and queue has a fixed ceiling to guarantee bounded memory usage:

| Resource | Default Limit | Notes & Tuning |
| --- | --- | --- |
| Local application sessions | 128 max | Total independent local processes and internal remote-proxy sessions per node |
| Inbound network sessions | 512 max | Separate budget for remote TCP/TLS/DTLS connections and UDP endpoints (`network_sessions` in `status`); does not consume local app slots |
| Discovered service instances | 4,096 max | Global discovery cache capacity |
| SDK callback queues | 128 items each for application, discovery, and subscription lanes | Running and queued callbacks both count; inspect handlers for blocking if a lane backs up |
| Per-app Field cache | 8 MiB total | Memory ceiling for cached Field values |
| C SDK input staging buffer | 8 MiB per `sx_app` instance | Tracked independently per `sx_app` handle; returns `SX_RESOURCE_EXHAUSTED` when exceeded |
| UDP TP reassembly | Unicast 4 MiB / 128 slots; Multicast 2 MiB / 32 slots | In-flight large message reassembly budget |
| TP reassembly timeout | 1000 ms (configurable) | Configured via `[domains].tp_reassembly_timeout_ms` |

When any pool reaches capacity, the SDK immediately returns `ResourceExhausted` (C: `SX_RESOURCE_EXHAUSTED` / `-14`). Use `someipxctl status` to inspect current utilization.

## Deployment Resource Budget Reference

The table below lists memory and queue ceilings across the daemon, IPC, network, and SDK by simultaneously live instances to aid target ECU sizing (`S` = local and proxy sessions, `W` = shards/workers, `B` = publication-enabled transport bridges, `R` = service/transport receivers; some logical limits overlap, and centralized/session budgets can be tuned via `[runtime]` in the [Configuration Reference](configuration.md)).

| Scope | Limits and Ownership |
| --- | --- |
| Daemon | Registry pool 32 MiB; centralized calls and queued publications share 64 MiB by default (borrowed per shard in 64 KiB chunks with exact-shortfall fallback near the ceiling). Connections 8 MiB, diagnostics 512 KiB, flight recorder 1,024 entries (160 B max detail each), trace 4,096 entries, discovery 4,096 services; 2 reserved diagnostic slots and 16 application snapshot slots. |
| Sessions | `S` defaults to 128 max; each local application has 4,096 pending call slots and 8 MiB shared by calls, publications, and retained Field values (both old and new values count as payload + 128 B during replacement). Inbound network adapters have 512 separate session slots. |
| IPC (counted per side of each connection) | Control and Data lanes each have an 8 MiB send budget; each daemon lane holds 128 queued items plus at most 1 actively writing message. Each reader has an 8 MiB active body budget plus up to 8 spare reuse blocks totaling 2 MiB (16 MiB active + 4 MiB spare across both lanes per side); receive storage frees when the final slice drops. |
| Network publications | Queued up to `W × 8 MiB` and 4,096 entries per shard (inside centralized usage). When domains share a shard, each domain's normal backlog stops at 2,048 entries / 6 MiB, and idle borrowed space can be reclaimed by sibling domains. After dequeue, each publication-enabled bridge stages up to 32 entries / 1 MiB (or one oversized item up to 8 MiB). |
| SD and receivers | Per domain 1,024 discovery entries and a separate 8,190-entry / 556,920 B reply pool. Each receiver (`R`) shares 32 pre-ACK samples across groups plus either a 2 MiB static cache (including 128 B per entry) or an 8 MiB dynamic Field recovery cache. |
| Network transport | Per UDP or outbound TP receiver 4 MiB / 128 assemblies; per event TP receiver 2 MiB / 32 assemblies (plus output allocation during out-of-order completion). Per TCP/TLS stream 16 KiB scratch; per gateway writer 128 slots / 8 MiB plus up to 4,096 superseded history keys and 128 KiB of domain names. Up to 8 retired UDP sockets per retirement pool for 120 s. |
| Rust SDK | Control and Data event queues 128 and 256 entries (8 MiB each); callback queues 128 slots each, input 32 MiB; shared result pool 128 slots / 64 MiB (256 B per call plus reply length + 512 B); central pending table 16 MiB. Result permits return on consumption, discard, or callback exit while receive buffers live until their final slice drops. |
| Direct channels and C SDK | Per direct channel 128 sends / 8 MiB, 16 MiB pending, 512 drain records, 8 MiB receive + 2 MiB spare (zero daemon call slots). Each C `sx_app` instance separately owns 8 MiB of input staging. |
| Local direct-channel detach retry task | One task per application handling up to 1,024 distinct obligations (up to 2,048 retained references across pending and in-flight sets during overlap/rebind); reasons truncate to 256 UTF-8 bytes and empty tables above capacity 64 shrink automatically. |

OS socket buffers, allocator overhead, thread stacks, TLS/DTLS contexts, and application memory must be measured separately on the target ECU.

---

## Logs and Diagnostics
<a id="logs-and-diagnostics"></a>

### Log Destinations and Runtime Level Control
- **Default `stderr` output**: Both `someipxd` and Rust/C SDKs emit single-line structured logs to `stderr` by default without implicitly creating local files. SDK applications spawn zero background log threads and honor `SOMEIPX_LOG` (e.g. `SOMEIPX_LOG=warn,sdk.call=debug`).
- **Explicit rotating files**: Set `[logging].file` (with optional `max_bytes` and `keep_files`) in the daemon's deployment TOML, or use `[sdk.logging]` / `set_log_file` / `sx_set_log_file` in an application.
- **External logging frameworks**: Register `set_log_handler` / `use_rust_log_facade` / `sx_set_log_handler` to forward sanitized records directly into `ara::log`, DLT, QNX `slog2`, diagnostic tool UIs, or third-party loggers.
- **Live level changes without restart**: Use `someipxctl log level <SPEC> [--duration SECONDS]` and `someipxctl log reset` to adjust daemon verbosity dynamically (see [CLI Reference](cli.md)).
- **In-memory protocol flight recorder (zero disk I/O)**: Even with file logging disabled, the daemon records up to 1,024 recent structured protocol transitions (domain online/pause, SD reboots, subscriptions, direct grants/revokes, TP failures, and TLS/DTLS reload or handshake errors—never retaining payloads or keys) in a fixed ring buffer queryable via `someipxctl events [--domain D] [--category C] [--limit N]`.

### Reading a Log Line

Both daemon and Rust/C applications emit single-line structured text logs:

```text
2026-11-15 16:19:50.240+08:00 WARN pid=20892 tid=12332606 sdk.c mono_ms=1849201 - operation=sx_app_connect status=-5
```

- **Dual timestamps**: Wall-clock timestamp with timezone (millisecond precision for multi-day history) plus `mono_ms`, a node-wide monotonic millisecond clock (Linux `CLOCK_BOOTTIME`, macOS/QNX `CLOCK_MONOTONIC`) for exact cross-process ordering even across clock jumps.
- **Origin**: `pid` and OS `tid` (`tid=-` if unavailable; optional `thread=<name>` when named).
- **Content**: Level, module target, and uniform `key=value` message after ` - `. All SOME/IP identifiers use zero-padded hex (`svc=0x1234`, `inst=0x0001`, `method=0x0001`, `event=0x8001`, `eg=0x0001`, `cli=0x0101`, `ses=0x0001`, `rc=0x55`). High-frequency fault paths use configurable lock-free token-bucket rate limiters in two profiles: `protocol` (`network.sd`, `network.connection`, `network.tp`, `network.listener`, `sdk.e2e`, default `20/500ms`: 20-event burst, 2/s steady) and `data` (`network.ingress`, `network.egress`, `network.response`, `network.event`, `runtime.delivery`, `runtime.event`, default `10/1000ms`: 10-event burst, 1/s steady), appending `suppressed=N` on the next emitted record during storms. Override or disable (`off`) via `[logging].rate_limit` / `[sdk.logging].rate_limit`, `SOMEIPX_LOG_RATE_LIMIT`, `someipxctl log rate-limit`, or `set_log_rate_limit` / `sx_set_log_rate_limit`. Overlong fields carry `truncated=true`; dropped records due to full async queues or I/O errors are summarized under `logging.loss`.

### Tracing a Failed Method Call Across Processes

Because a call crosses client, daemon, and provider threads, **correlate by IDs first and thread IDs second** rather than guessing by timestamp:

1. **Locate the failed operation in the client log**: Search the client application log for `sdk.call` and note `boot` (daemon boot ID), `session` (client session ID), and `operation`. If `stage=local_admission` is present, the call was rejected locally by the SDK—read the error on that same line.
2. **Determine centralized vs. direct path**: Steps 3–5 apply to centralized calls routed through `someipxd` (remote calls, Fields, collaborative services, or local calls before direct attach). If the method or subscribed event uses **local direct transport** (check `direct` in `someipxctl status`, or query `method_path` / `event_path` and C99 `sx_app_method_path` / `sx_app_event_path`), the daemon log will have no `runtime.failure` entry, `someipxctl trace` will not sample it, and no daemon-triggered `sdk.callback` status check will appear on the provider; correlate `sdk.direct` and `sdk.call` directly across client and provider logs using `boot`, `session`, `peer`, `grant_id`, `generation`, and `operation` (provider `trace_id`).
3. **Check last confirmed step in the daemon log (centralized path)**: Match `runtime.failure` by `boot`, `app`, and `operation`. Read `trace_id` and `last_confirmed` (e.g., `transport_write_complete` means local network write succeeded, not that the peer received it).
4. **Distinguish unregistered method vs. unready service (centralized path)**: For `no_handler`, check `registered_session` and `registered_providing`: present with `registered_providing=false` means the method is registered but the service is not yet all-or-nothing ready; absent means no handler was registered—check `runtime.registration` for `registered`, `released`, or `session_ended`.
5. **Check provider log when delivered locally but timed out (centralized path)**: Search the provider log for `sdk.callback` matching `boot`, provider session, and `trace_id`:
   - `Queued`: Still waiting in the SDK callback queue;
   - `Running`: Actively executing—inspect the application callback thread identified by `callback_tid` (the leading `tid` is the SDK status-check thread);
   - `Deferred`: Application took ownership of a deferred response handle—check application async code;
   - `NotTracked`: Callback was no longer tracked in the SDK when checked.
