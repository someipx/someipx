# someipx System Architecture & Design

English | [简体中文](../design.md)

This document describes the architecture, key mechanisms, and core design trade-offs of someipx.
<!-- repository-only:start -->
For product requirements see [requirements.md](requirements.md), and for per-requirement status see [progress.md](progress.md).
<!-- repository-only:end -->

---

## 1. Design Goals and Core Principles

someipx is a high-performance automotive Ethernet SOME/IP communication protocol stack and SDK composed of a resident communication daemon (`someipxd`) and application-side SDK libraries. The daemon centrally owns node network protocol state, while independent application processes connect over local IPC for service discovery, events, method calls, and field access.

Core architectural principles:

1. **Single owner of host network protocol state**: Application processes never open network sockets, run SOME/IP-SD timers, or cache network connection state. All wire framing, TP reassembly, routing, and connection multiplexing belong to `someipxd`.
2. **Owner-scoped resource management**: The daemon manages control sessions, registrations, and centralized traffic. Application SDKs manage local direct channels, direct in-flight calls, and local buffers. Control and direct disconnects are handled independently.
3. **Explicitly separated communication states**: Service discovery availability, transport readiness, subscription acknowledgment, payload delivery, and call completion are distinct states represented by explicit events rather than collapsed into one coarse status.
4. **Separate recovery for network vs. process restarts**: Network recovery preserves active application intent. After a daemon restart, applications re-establish control sessions and re-register handlers and active offers; historical calls and unacknowledged replies are never replayed automatically.
5. **OS-independent protocol core**: Wire codecs (`crates/wire`) and deterministic protocol state machines (`crates/protocol`) are pure Rust with zero OS, socket, clock, or async-runtime dependencies, allowing the live daemon, offline virtual-clock simulations, and stateful fuzz targets to execute the exact same state machine.
6. **Bounded queues and buffers everywhere**: Network buffers, IPC queues, callback lanes, TP reassembly buffers, and log queues all enforce explicit ceilings, applying backpressure (`ResourceExhausted` or data-loss alerts) rather than unbounded memory growth.

---

## 2. System Components and Workspace Organization

### 2.1 Processes and Components

- **`someipxd` daemon**: Background core (also embeddable in-process via `someipx_daemon::DaemonBuilder` with native Unix `NOTIFY_SOCKET` `sd_notify` reporting) handling config validation, local IPC server, SOME/IP-SD, socket multiplexing, TP segmentation/reassembly, TLS/DTLS channels, and runtime metrics.
- **`someipxctl` CLI**: Local command-line utility for offline config checks, runtime snapshots, zero-disk-I/O in-memory protocol flight-event dumps (`events`), microsecond-level per-stage latency tracing (`trace`) without modifying application code, and (for authorized local UIDs) certificate reloads, live log tuning, or per-domain pause/resume.
- **Rust SDK (`someipx-sdk`)**: Async and blocking Rust API centered on `Application`, encapsulating IPC, local direct transport, E2E protection, and callback dispatch.
- **C / C++ SDK (`someipx-sdk-c`)**: C99 typed header (`include/someipx.h`), zero-dependency header-only C++17 RAII wrapper (`include/someipx.hpp`, `-fno-exceptions` compatible), and shared/static libraries transferring raw byte payloads without parsing business structs.
- **Code Generator (`someipx-gen`)**: Generates standalone Rust and C99 codecs from `.sidl` schemas and `profiles.toml` wire profiles.

The diagram below illustrates process boundaries and communication paths at runtime: eligible same-host traffic flows directly over `socketpair` channels bypassing the daemon, while control operations, Fields, collaborative services, and remote traffic traverse `someipxd`.

![someipx Runtime Architecture: Process Boundaries and Communication Paths](diagrams/runtime-architecture.drawio.svg)

### 2.2 Workspace Crate Layers

The diagram and table below show crate layering from a developer perspective:

![someipx Workspace Crate Layers and Shared Foundations](diagrams/workspace-layers.drawio.svg)

| Crate Path | Responsibilities & Boundaries |
| --- | --- |
| `crates/wire` | OS-independent Rust SOME/IP & SOME/IP-SD codecs, primitive codecs, TP reassembly, and byte-budget accounting |
| `crates/protocol` | OS-independent deterministic protocol core (only `someipx-wire` as a normal dependency): microsecond monotonic time (`MonoTime`/`MonoDuration`), protocol identities/association generations, and the SOME/IP-SD state machine (`sd::SdMachine`) shared by the daemon, offline simulations, and fuzz targets |
| `crates/sim` | Test/fuzz-only deterministic simulation primitives (`VirtualClock`, `Prng`, `EventQueue`, `SimConfig`); never a normal dependency of any product crate |
| `crates/codegen` | `.sidl` schema & `profiles.toml` parser and Rust/C99 serializer generator |
| `crates/ipc` | Binary local IPC between daemon and applications (control, centralized data, and direct channels) |
| `crates/config` | Strict TOML config parser, multi-file conflict checker, and atomic effective config compiler |
| `crates/platform` | OS abstraction layer: domain-bound UDP/TCP/multicast sockets (including non-loopback NIC binding on macOS/Linux and Linux multicast isolation), NIC enumeration, route notifications, thread CPU timing, and OpenSSL-backed async TLS/DTLS |
| `crates/transport` | Real-socket SOME/IP-SD driver (`DiscoveryDriver`), destination/interface-aware UDP datagram sockets, and Linux batch UDP (`recvmmsg`/`sendmmsg`) helpers |
| `crates/runtime` | Domain-sharded protocol-core state machine library: global session table and sharded quotas, per-domain routing, subscriptions, call tracking, direct-grant coordination, and capacity enforcement (zero network/TLS dependencies) |
| `crates/daemon` | Daemon and CLI binaries (`someipxd` / `someipxctl`): explicit-context fixed worker pool, configuration worker, dual-lane IPC sessions, interface monitoring, endpoint pool, and shard-scoped SD/event-bridge/gateway/outbound network actors |
| `crates/sdk-rs` | Rust application SDK |
| `crates/sdk-c` | C99 bindings for C/C++ applications |
| `crates/observability` | Async rotating file logging and runtime metrics |

---

## 3. Application Attachment, Sessions, and Resource Ownership

### 3.1 Control Session and Direct Transport Lifecycles

The daemon distinguishes every attachment by boot ID, session ID, and monotonically increasing connection ID. `ServiceToken` represents a consumer's live grant to use a service. On Unix, when a single local provider serves a service and both peers are local applications, ordinary RR methods, FF methods, and events (including E2E-protected members) automatically attach over a local direct channel. Fields, multi-application collaborative services, remote services, initial pre-attach windows, and non-Unix hosts continue on the centralized daemon data lane.

The daemon verifies peer kernel credentials (`uid`, `gid`, `pid`, `instance_token`), service completeness, and method ownership. Startup generates a nonzero `boot` ID from the OS CSPRNG so restarts never reuse predictable session identifiers. Direct grants are valid only within the active control session; when an `Authorizer` policy is installed, direct grants fail closed by default and are issued only after `authorize_direct` approves both peers' kernel `PeerIdentity`, while replacing the authorizer immediately revokes existing direct grants.

### 3.2 Establishing and Revoking Local Direct Channels

`someipxd` tracks method ownership by `(domain, service, instance, major, method)`. When granting direct transport, it creates a connected Unix stream `socketpair` and sends `DirectAttach` first to the provider and then to the caller—each peer receives only its own descriptor without listening sockets or credential handshakes. The daemon retains its local descriptor copy until the peer sends `DirectAttachAck` (or until revocation, disconnect, or a 5-second timeout) so kernels such as macOS cannot prematurely tear down in-flight `SCM_RIGHTS` descriptors. If either side fails to accept the grant, the other receives revocation or EOF.

The control lane reads frames via `recvmsg`: the receiver reads the first byte separately so only a grant frame's first byte may carry a single `SCM_RIGHTS` descriptor, while the sender avoids resending ancillary data after a partial write. Direct channels reuse IPC framing and length validation with bounded per-channel send and receive queues.

The daemon records a pending grant under the target domain-shard lock, creates and configures the `socketpair` outside the lock, and re-checks grant validity under that shard lock before returning `DirectAttachment` descriptors to dispatch outside the lock. RR and FF methods share the token's direct connection; events reuse the same mechanism with independent per-subscription grants so closing an event channel never interrupts method calls on the same token. Direct FF sends complete upon local queue admission and coalesce up to 8 frames per write under backlog.

For events, the publisher passes already-delivered direct subscription handles alongside the event to the daemon, which skips those handles and fans out only to remaining local and remote subscribers. Direct sends do not wait for per-message ACKs; Field notifications always use the centralized path.

Because `DirectAttach` may arrive before a `ServiceToken` creation reply, callers route by `(session, token_handle, method)` and fall back to the centralized lane until attached. Already-submitted requests never reroute on disconnect. On `stop_offer`, revocation, or disconnect, the SDK closes the entrance gate so queued requests cannot enter business handlers and fails pending callers cleanly.

`someipxd` notifies surviving peers via `DirectDetach`; SDKs also notify the daemon to revoke grants upon direct disconnect. Explicit deferred replies confirm only after reserving result capacity and submitting the response.

### 3.3 Control Disconnect and Recovery

Normal operation uses no grant heartbeats, periodic renewals, or time-based grant expiry. SDKs detect control loss via connection events and reconnect with backoff only after disconnect. Call timeouts, protocol timers, and SD TTLs keep running.

| Event | Handling |
| --- | --- |
| Unexpected control disconnect | SDK clears all direct grants and service tokens; daemon revokes grants on surviving peers |
| Direct disconnect, app exit, or capability loss | Close affected entrances and fail pending waits while keeping committed results; cannot re-attach while offline; daemon reconciles StopOffer, StopSubscribe, and releases |
| Explicit release, revocation, or graceful shutdown | Close local entrance and fail pending waits; peer observes revocation or EOF |
| Daemon recovery | Establish new control session and re-verify credentials/permissions; old calls never replay |

After reconnecting, the SDK restores ordinary method registrations, Fields (sending each Field's locally cached latest business value with `RegisterField` without double-registering Field setters as ordinary methods), and active offers. Providers maintain one authoritative latest-value cache per registered Field covering initial values, `publish_field` updates, and committed Setter results so the restarted daemon and subscribers synchronize automatically. New handles commit only if the session remains live and local registrations did not change during reconciliation; consumers acquire fresh tokens.

---

## 4. Strict Configuration and Atomic Activation

Provider and consumer configs share one identity/version/member schema while restricting role-specific deployment fields (only static remote services take peer addresses; dynamic consumers take endpoints from compatible Offers). Runtime lookup keys on `(domain, service_id, instance_id, major)`; `minor` enforces the consumer's minimum compatible version.

Compilation and activation rules:
- **Reject unknown fields**: Typos fail fast at parse time.
- **Multi-source merge without silent overrides**: Multiple `--config` files and per-app submitted configs merge in memory; conflicting keys fail startup/connect rather than letting later files win.
- **Unified timing synthesis**: Service-level `offer_timing` overrides merge field-by-field with domain defaults before conflict checks, TTL validation, SD scheduling, and offline inspection.
- **Shared compiler**: `someipxctl config check` and `someipxd` share the exact same config compiler; deployment additionally reserves ports and loads TLS material.
- **Atomic port reservation**: All declared sockets bind before activation; any failure rolls back the entire load cleanly. When `--lock-platform-config` is enabled, the daemon rejects application documents containing `domains` or `security_profiles` before insertion, compilation, or file reads, letting apps reference preloaded platform names only.

---

## 5. Service Provisioning, Discovery, and Lifecycles

### 5.1 Interface Monitoring and Domain Online State

The daemon watches native OS routing events (`PF_ROUTE` on macOS, `NETLINK_ROUTE` on Linux) alongside a low-frequency fallback poll (or short polling where event notifications are unavailable). Route events act strictly as wakeups to re-enumerate interfaces; online state is determined from actual enumerated addresses and `UP` flags. When a domain's interface drops or changes address, affected endpoints stop promptly and service availability updates.

### 5.2 All-or-Nothing Service Readiness

Because multiple local processes may cooperatively implement a single service instance, the daemon enforces strict completeness:
- `offer_service()` registers only that application's intent;
- **Only when every declared Method has a registered handler, every declared Field has an initial value, and all required sockets are bound** does the service become Available and broadcast SOME/IP-SD Offers;
- If any required capability disappears (e.g., a process crashes), the daemon withdraws the service immediately with StopOffer.

### 5.3 Discovery Timing and Half-Cycle Optimization

SOME/IP-SD follows AUTOSAR timing rules:
- **Initial Wait**: Random initial delay during which incoming Finds are ignored until the host stabilizes.
- **Half-Cycle Multicast & Silent Main Phase (`PRS_SOMEIPSD_00421` / `00422` / `00423` / `00356`)**: In Main Phase, when `cyclic_offer_ms > 0` and a Find arrives:
  - If `< cyclic_offer_ms / 2` has elapsed since the last actual Offer, reply via unicast to the requester;
  - If `>= cyclic_offer_ms / 2` has elapsed, reply via multicast and reset the cyclic timer.
  - When `cyclic_offer_ms == 0`, after completing Initial Wait and Repetition Phase the service enters a silent Main Phase with no periodic multicast Offer (`next = None`); in SD-enabled domains this requires infinite `ttl_seconds = 0xFFFFFF` so consumer leases never expire silently, disables half-cycle multicast optimization, and responds via unicast to valid `FindService` requests with `Unicast Flag = 1` (while `Unicast Flag = 0` follows the domain's `find_without_unicast_flag` policy).

### 5.4 Deterministic SD State Machine and Transport Driver Boundary

All SOME/IP-SD protocol state and decisions reside in the OS-independent `someipx-protocol::sd::SdMachine` ([crates/protocol/src/sd/mod.rs](../../crates/protocol/src/sd/mod.rs)), covering logical peers (with the 1,024-peer cap), unicast and multicast Session/Reboot sequences, Offer/Find/Subscribe timing phases and retries, subscription registrations and leases, reply capacity reservations, and outbound datagram composition. The live daemon, offline simulations, and `sd_stateful` fuzz target drive this single `SdMachine`.

- **Separated transmission preparation and commit**: `SdMachine::prepare_transmit` selects an eligible peer, combines entries, and revalidates registration IDs, leases, local endpoints, and association generations immediately before the socket write, keeping at most one unconfirmed `TransmitId` in flight per Session sequence. Every tracked send timer (`Offer`, `StopOffer`, `Find`, `Subscribe`, `StopSubscribe`) and delayed response carries a monotonic generation so stale completions or failures cannot re-arm timers after policy disablement, reconfiguration, service withdrawal, or peer replacement. Only after the driver completes a nonblocking write and reports `TransmitOutcome::Sent` does `complete_transmit` advance Session/Reboot, commit timers, and release Field initial values for still-valid registrations. `WouldBlock` and `Failed` never consume Session IDs, preserve per-peer order for admitted replies while letting other peers progress, and duplicate or stale `TransmitId` completions are ignored without reviving expired registrations.
- **Transport driver.** `DiscoveryDriver` owns the sockets, readiness waits, delay sampling, error mapping, rate-limited logging and shutdown drain. The daemon supplies full policy and readiness snapshots. Through `DriverSync` it drains pending TCP accepts and refreshes association generations before admitting incoming requests or writing outgoing packets.
- **Notification cancellation.** For mixed-transport Eventgroups the event bridge uses `ProviderSubscriptionDeps` to bind each event or Field initial value to the registration and writer. Revoking either `LivenessFlag` invalidates queued work and wakes pending writes. A shared target can still send for another valid participant. Already accepted TP segments remain committed. Cancelling an outstanding DTLS write retires the session.
- **Connection ownership.** [GatewayRegistry](../../crates/daemon/src/async_gateway.rs) tracks live tasks by `(peer, transport)` using weak references. When a new connection takes over a service, every older live writer for that pair records the service key in `superseded`, including keys temporarily absent from its service table. Late refreshes cannot reclaim the key even after the new connection exits. Other services on the same writer can still refresh. Unregistration removes the task from the registry. Its key set lives until the last writer reference drops.
- **Zero SD binds on static domains**: Domains without SD (`discovery = None`) instantiate no `DiscoveryDriver` and bind zero SD sockets (retaining the port-0 `static_control` connection diagnostic entry); static subscriptions and event delivery run directly over the event bridge subscription table and actual data endpoints.

---

## 6. Event Publish/Subscribe

- **Eventgroup mapping**: Applications subscribe by Event ID; SDK and daemon map them to configured Eventgroups automatically.
- **Shared subscription coalescing**: Multiple local consumers subscribing to the same Eventgroup share a single wire subscription; incoming network events fan out locally inside the daemon.
- **ACK endpoint vs. event destination isolation**: SD Endpoint Options may specify where ACKs go, but providers validate event destinations against the Subscribe source IP and the domain's `allowed_subscriber_addresses` allowlist; fixed server-configured multicast endpoints ignore client-requested multicast addresses.
- **Peer reboot recovery**: On detecting peer reboot, the daemon clears stale routes and cached Field initial values before admitting the new Offer, and waits for new receive endpoints to bind before sending Subscribe.
- **ACK validation and initial values**: Dynamic subscriptions turn `Active` only after a valid peer ACK, triggering Field initial-value delivery (also re-sent when a collaborative local service regains readiness).
- **Ordered replies across consecutive Stop/Subscribe**: On receiving a unicast message containing StopSubscribe, queued outbound replies flush first so rapid Stop/Subscribe sequences do not turn deliverable ACKs into NACKs; under true backpressure, registration IDs prevent stale ACKs or initial-value tasks from attaching to a newer subscription.
- **Static targets and dynamic coexistence**: Domains without SD bind no SD sockets and rely solely on the event bridge subscription table and actual data endpoints; once a dynamic subscription supersedes a static target with matching logical peer identity, ending that dynamic relationship never restores the superseded static address while unrelated static subscriptions keep running.

---

## 7. Method Call Model: One Call, One Outcome

Methods support Request-Response (RR) and Fire-and-Forget (FF):
- **Single-outcome guarantee**: Centralized calls are tracked by the daemon; direct calls are tracked by the caller SDK per `(connection_generation, op_id)`. Reply, timeout, cancel, revocation, and disconnect race for the same pending slot; replies arriving before full request send cannot complete a call, and once an outcome commits it can never be overwritten.
- **Remote proxy replies**: Network responses deliver directly into the daemon's call logic without redundant proxy ACKs.
- **Late-reply isolation**: Responses arriving after a `Timeout` are dropped by operation ID without affecting subsequent calls.
- **Explicit `Response` vs. `Error`**: Both Rust and C SDKs preserve the wire distinction between normal `RESPONSE` (even with non-zero return codes) and `ERROR` messages carrying extended error details.

---

## 8. Fields

Fields unify state storage and change notifications:
- **Getter**: Unprotected Field Getters are served directly from daemon cache for low latency; E2E-protected Field Getters route to the provider SDK to verify the request and protect the cached response.
- **Setter**: Serialized to the owning provider application; upon success (and valid E2E check/length when protected), updates the cache and broadcasts a notification.
- **Notifier**: Broadcasts updates to all subscribers and synchronizes the latest cached value to new subscribers on activation.

---

## 9. Transport and Automatic SOME/IP-TP Segmentation

- **Automatic TP segmentation and reassembly**:
  - UDP/DTLS automatically enables SOME/IP-TP. Payloads `<= 1400` bytes (adjusted for DTLS overhead) go as a single datagram; larger payloads segment into 1,392-byte chunks (16-byte aligned for non-final segments).
  - The reassembler delivers only complete payloads. For in-order TP, it reserves the full buffer capacity plus 128 bytes of bookkeeping before allocation. If the previous message's size hint or geometric growth exceeds the available budget, it retries with just enough capacity for the received data. Subsequent segments reuse the charged space. Before switching to out-of-order storage or handing off a completed payload, it trims unused space and releases the corresponding charge. Out-of-order storage charges retained data plus 128 bytes per fragment, independent of the offset. The output keeps its reservation until the last reference or slice is dropped.
  - The reassembler tracks the earliest deadline to avoid full-table scans on every packet. Per `PRS_SOMEIP_00742` and `PRS_SOMEIP_00750`, only one active Session ID is kept per `(source, client, method)`; a newer Session ID supersedes an incomplete earlier one and logs `network.tp` / increments `tp_session_superseded`. `FastBuildHasher` used in TP reassembly and runtime metric maps draws a per-instance 64-bit random seed and applies Murmur3 `fmix64` finalization so untrusted network keys cannot trigger algorithmic HashDoS.
  - On the sender side, `tp_separation_time_us` (`0..=1_000_000` µs, `PRS_SOMEIP_00731`) can be set at domain, service (`[[services]]` / `[[remote_services]]`), or UDP/DTLS member (`methods` / `events`) granularity with `member > service > domain` precedence (explicitly rejected on pure TCP/TLS services or members). Because pacing is applied per outbound TP message in user space rather than as a kernel socket option, distinct services or members sharing one UDP/DTLS port or client association may carry different pacing intervals: `0` preserves full-rate delivery and Linux `sendmmsg` batching, while `> 0` parks paced multi-segment jobs between segments (with deadline/cancellation awareness). Subsequent messages on the same logical stream (`(target, service_id, method_id)` on the gateway; `(service_id, method_id)` on outbound clients) serialize FIFO behind an active paced burst per `PRS_SOMEIP_00742` / `00750` so TP sessions never interleave or overtake each other, while distinct streams and unpaced `0 µs` jobs proceed immediately without head-of-line delay.
  - Connected UDP clients process each receive batch before awaiting delivery. After admitting the first segment, they group adjacent non-final segments with identical frame sizes and SOME/IP headers. The reassembler checks every TP offset and length, grows the byte reservation once for the contiguous prefix and appends directly; completing an in-order message records its length as a bounded initial capacity hint (capped by the byte budget and 128 KiB) for subsequent multi-segment assemblies to avoid repeated doubling reallocations on steady large streams. Header changes, gaps, overlaps, final segments and failed reservations resume individual admission at the first unconsumed datagram. This preserves the original reception time, rejection point and completion return code.
  - Connected UDP readers count datagrams across short reads. A short read can be followed immediately by more data. Bursts containing TP stay on `recvmmsg` batching rather than dropping back to single-datagram probes. After 16 datagrams (24 if the burst contains TP), the reader yields so IPC writers on the same worker can drain session queues. Each receive is capped by the remaining allowance.
  - A worker with multiple outbound UDP associations can distribute reception and TP reassembly across other workers in round-robin order. Only the receiver registers read interest. The domain worker waits for the receiver to confirm socket registration within the connection deadline before reporting readiness. If it cannot dispatch the task, it registers the socket locally for both reads and writes. Registration failure, loss of the confirmation channel or timeout fails connection setup. Closing the association or stopping the daemon ends the receiver.
- **Idle direct writes and Linux batch UDP I/O**:
  - Previously, offloaded outbound UDP associations omitted a domain-local `tokio::net::UdpSocket` to avoid duplicate read wakeups (`EPOLLIN`) on the domain worker, which also prevented them from using idle small-packet direct sends and Linux `sendmmsg` TP batching. Local and offloaded outbound UDP associations now share one non-blocking write handle (`Rc<tokio::net::UdpSocket>` when local; non-blocking `Rc<std::net::UdpSocket>` with no read registration when offloaded), decoupling outbound send optimizations from which worker runs reception:
    - **Idle direct send conditions**: When the writer task is idle, the send queue is empty, and a plaintext UDP message fits in one datagram (`<= 1400` bytes and within datagram budget), both local and offloaded associations perform an immediate non-blocking send. Request deadlines are re-checked after awaiting connection setup, immediately before non-blocking direct sends, and again after `writable().await` returns before transmitting on both local and offloaded write handles so expired RR/FF requests return `TimedOut` without transmitting (a single-request send timeout preserves the shared physical association). The monotonic send timestamp is recorded before the transmit syscall so a concurrent receiver on another core cannot reject a fast reply as arriving before send completion. On `WouldBlock`, the request falls back to the bounded writer queue; an offloaded association lazily registers a write-only `AsyncFd` (`Interest::WRITABLE`) on the first `WouldBlock` without ever registering read interest. When the writer queue has backlog or active TP pacing, new messages enqueue in order without bypassing earlier work.
    - **Linux TP batch send conditions**: `someipx_transport::datagram::try_send_segments` accepts any `NonblockingUdpFd` (`tokio::net::UdpSocket` and `std::net::UdpSocket`) through one shared `sendmmsg(2)` implementation. When `tp_separation_time_us == 0` and an unpaced TP request spans multiple segments, both local and offloaded associations submit up to 24 segments per batch and yield at 24-segment burst boundaries; partial batch sends advance by the exact count accepted, and `WouldBlock` falls back to single-segment writable waiting before resuming batching without re-sending accepted segments.
    - **Epoch rotation and teardown**: Ephemeral offloaded UDP sockets use the same handle for Session ID wrap quarantine without registering reactor interest; the association actor incorporates the earliest retired-socket expiry into its existing sleep timer so quarantined ports release on schedule even when the association remains completely idle with no new traffic. Closing or rebuilding an association drops the write handle, any lazy write-only `AsyncFd`, and the event channel so the peer-worker receiver exits cleanly.
  - Plaintext TCP frames continue to attempt immediate `Rc<TcpStream>` vectored writes when idle, queueing only unwritten tails on partial write. On Linux, UDP receivers batch up to 16 datagrams via `recvmmsg` (parsing single-message datagrams zero-copy in place), and server-side UDP TP bursts (`tp_separation_time_us == 0`) and multi-target single-packet notifications submit batches via `sendmmsg`.
- **UDP diagnostics**. Read back buffers when attaching an application socket and compare sizes using platform accounting rules. On Linux, connection snapshots sample `SK_MEMINFO_DROPS` from `SO_MEMINFO` and check `SO_COOKIE` before and after sampling to detect descriptor reuse. The monitor neither holds the socket open nor requires another packet after a drop.
- **Business socket buffers, TCP dead-peer detection, multicast TTL, and Ethernet QoS**: Domain buffer settings apply on UDP/DTLS bind and before TCP/TLS listen/connect (re-applied post-connect on macOS before traffic or TLS handshake since macOS may adjust buffers during TCP handshake). Failed reservations never alter active sockets. Domain `tcp_keepalive` applies keepalive probes (`idle_secs`, `interval_secs`, `probes`) and optional Linux `TCP_USER_TIMEOUT` (`user_timeout_ms`, returning `Unsupported` on non-Linux) uniformly to accepted server sockets and outbound client sockets; domain `multicast_ttl` (`1..=255`) applies IPv4 `IP_MULTICAST_TTL` / IPv6 `IPV6_MULTICAST_HOPS` to both SD and UDP/DTLS sockets. Domain and service `qos` apply `dscp` (IPv4 `IP_TOS` / IPv6 `IPV6_TCLASS` shifted `dscp << 2`) and Linux `SO_PRIORITY`; services sharing a port must share identical effective QoS, and outbound clients isolate physical associations with distinct QoS markings.
- **Ordinary Profile E2E session wrap rotation (`PRS_SOMEIP_00521`)**: Both unprotected calls and Ordinary Profile E2E calls whose `session_id` advances in the SDK rotate the transport epoch (new UDP source port or rotated TCP connection) on `65535 -> 1` wrap so late responses from an earlier cycle cannot collide with the new cycle.
- **TLS/DTLS mutual authentication, stateless DTLS cookies, OpenSSL 3 Provider/URI keys, and online reload**: Certificates, keys, and CRLs load and validate atomically before activation. TLS and DTLS enforce hostname/IP verification and share an explicit weak-algorithm exclusion list (no NULL, anonymous auth, MD5, DES/3DES, RC4, IDEA, SEED, DSS, SRP, or PSK). DTLS listeners enforce RFC 6347 stateless cookie exchange (`SSL_OP_COOKIE_EXCHANGE` + `DTLSv1_listen`): a 32-byte CSPRNG secret rotates every 60 monotonic seconds (with one-window grace), authenticating peer IP and port via `HMAC-SHA256` with constant-time comparison and capping work to 16 packets per wakeup so spoofed UDP floods never allocate `Session` state or consume session slots before completing `HelloVerifyRequest`. Setting `require_client_auth` requires server identity, and servers enforce client certificate chain, validity, CRL, and optional `allowed_client_names` (DNS/IP SAN) checks. Private keys may come from PEM files or OpenSSL 3 `OSSL_STORE` URIs (`private_key_uri`) with optional `openssl_providers` and `openssl_property_query`, loaded strictly non-interactively via `UI_null()`; `file:` URIs apply the same `O_NONBLOCK` regular-file check and 4 MiB limit. Each context carries a `context_generation`; reloads triggered by `SIGHUP` (async-signal-safe self-pipe preserving `errno`, dispatched asynchronously with single-flight coalescing off the accept loop) or the `ReloadSecurity` control command atomically swap contexts and bump `context_generation` on success (resetting active secure connections to rebuild), keeping existing contexts and in-flight connections intact on any failure.
- **TCP stream framing**: Length-delimited stream decoder reusing a 16 KiB read buffer per connection (no TP over TCP); DTLS retains a 64 KiB buffer to prevent datagram truncation.

---

## 10. Threading Model and Callback Lane Isolation

`someipxd` runs a fixed-size worker pool (default 4, configurable `1..=16` via `--workers`) for network I/O and IPC sessions, partitioning runtime state into a lightweight `GlobalState` (session registry, unique app-name index, versioned `Authorizer`, and chunked byte budget `ShardedQuota`) plus 128-byte cache-line-aligned `DomainShard`s aligned 1:1 with workers. Each network domain hashes deterministically to one worker and its matching `DomainShard`; single-domain sessions pin to their domain's worker, multi-domain sessions distribute round-robin across workers, and unconfigured local sessions land on worker 0. Resource handles, service tokens, and call IDs encode their target shard (`(seq << 4) | shard_id`), and every operation holds at most one `DomainShard` lock at a time (Single-Shard Rule) so independent domains execute centralized calls, event fan-out, and timeout expiry in parallel without cross-domain lock contention. Every worker runs its own 10 ms `expire_shard` tick and wakes local SD, remote-routing, and event-bridge tasks through per-shard `watch` channels, while outbound connection queue counters and per-shard runtime metrics update lock-free via atomic slots. Cross-shard multi-domain calls synchronize with concurrent `Cancel` through a two-step session-admission handshake, and disconnects follow a Dekker `SeqCst` protocol cleaning touched shards before removing the global session entry.

![someipx Threading Model and Callback Lane Isolation](diagrams/thread-model.drawio.svg)

Inside the application SDK (`crates/sdk-rs/src/pools.rs`), connect creates 3 pools by default (5–7 threads) and lazily creates the subscription pool on first subscribe (2 threads, 7–9 total), with independent item/byte ceilings and serialized per-handler queues:
- **I/O pool (`io`, default 1, configurable 1–16)**: Single-threaded Tokio event loops driving IPC, direct channels, and timers; with multiple workers, control, data, and direct sockets distribute round-robin and register on their assigned loop.
- **Business callback pool (`biz`, 2–4 threads based on CPU count)**: Method handlers, Field setters, and event notifications.
- **Control callback pool (`ctl`, 2 threads)**: Shared by **discovery**, **explicit call results**, and **diagnostic alerts**, each with an independent capacity ceiling.
- **Subscription callback pool (`sub`, 2 threads, lazy)**: Executes subscription state callbacks separately until shutdown.

All four worker counts can be configured in `[sdk]` (`io_workers`, `control_workers`, `business_workers`, `subscription_workers`, each `1..=16`) or via `Config::with_worker_counts`, down to a minimal single thread per pool. The Rust SDK, C SDK, and `someipxd` accept optional `on_thread_start` hooks invoked once per spawned worker thread with role, index, and name (for real-time scheduling, CPU affinity, or monitoring). Production code in `sdk-rs`, `sdk-c`, and `runtime` uses `parking_lot` locks to eliminate `std::sync::Mutex` poisoning.

I/O threads decode and check admission before handing work to callback pools—user callbacks never run on I/O threads. Idle callback workers wake directly via condition variables; under load, tasks queue while preserving per-handler FIFO order. Rust `call().await` and `post().await` notify awaiting futures directly without traversing callback pools.

One deadline task per control session manages both centralized and direct call timeouts, holding only weak references to direct connections and releasing session locks before removing expired entries. On timeout with E2E enabled, the SDK feeds `NoNewData` into the local state machine immediately and returns `Timeout` with the updated `e2e` status.

### 10.1 Local Fast Paths and High-Rate Event Scheduling

Event publishes reserve result capacity up front and occupy business queue slots only when queueing is required. When an event is already registered, no prior publishes are queued, and the administration lock is immediately available, the calling thread verifies the offer generation and writes directly to local direct subscribers; the daemon skips those already-delivered handles for remaining targets. Queued publishes re-check the offer generation before executing so stale events from before a `stop_offer` never leak to a restarted offer.

Shutdown tasks signal worker exit even if the caller times out or drops the future. Callback workers yield after 16 consecutive tasks on one handler to prevent starvation. In the C SDK (`crates/sdk-c/src/application.rs`), completion guards inside callbacks automatically decrement in-flight counts on drop during pool shutdown so `sx_app_deinit` never deadlocks and C callbacks never run after close.

When sending IPC frames, idle channels attempt an immediate non-blocking vectored write (assembling header + metadata on the stack) and arm write timers only if blocked; readers/writers yield after 8 consecutive ready frames. Inside `someipxd`, high-rate event publish/receive paths drain directly without triggering config snapshots or SD reconciliation; the event bridge iterates receivers in place without cloning key lists and skips `DomainShard` locking for idle receivers; each worker's `current_thread` reactor uses `event_interval(4)` so busy local task batches cannot starve IPC or socket readiness notifications; command deduplication uses fixed bitmaps. Both SDK and daemon raise Unix domain socket data-lane buffers to 512 KiB when defaults are smaller (so 64 KiB + framed headers fit comfortably), keeping control lanes at OS defaults.

---

## 11. Resource Ceilings and Backpressure

Every IPC connection reserves payload bytes by frame length before reading the body and releases them when the last payload reference drops, with a bounded per-connection freelist (up to 8 buffers, max 2 MiB total) for identical-size 4 KiB–1 MiB frames while small frames use thread-local allocation.

The daemon bounds sessions, registrations, centralized calls, discovery entries, and network buffers independently—inbound network sessions have a separate 512-slot budget from the local application/proxy budget. Deployment configurations (or `DaemonBuilder::runtime_limits`) may configure a top-level `[runtime]` table with `max_sessions` (`1..=1024`, default `128`), `centralized_memory_bytes` (`64 KiB..=1 GiB`, default `64 MiB`), `max_session_memory_bytes` (`4 KiB..=centralized_memory_bytes`, default `8 MiB`), and `max_session_pending_calls` (`1..=65536`, default `4096`). Any application submitting `[runtime]` during `Attach` is explicitly rejected regardless of `--lock-platform-config`. Shared payload byte budgets use `ShardedQuota`, borrowing fixed local chunks in the common case and falling back to exact byte reservations near capacity so multi-core workers avoid atomic contention while single-shard capacity limits stay exact; in addition, each local session enforces its own centralized memory and pending-call ceilings on centralized calls and event/payload admission so a noisy application hitting its quota receives `ResourceExhausted` without starving sibling applications on the same shard, and its counters return strictly to zero upon release or disconnect. Centralized timeouts pop in deadline order per shard without full scans, and each shard owns an isolated `PublicationQueue` that caps per-domain backlog whenever multiple domains share a shard (reporting `Event::Gap` only to the overflowing publisher). Direct peers enforce their own pending-call and buffer limits without consuming daemon call slots. In the C SDK, each `sx_app` instance maintains its own isolated 8 MiB input staging budget and rejection tracker.

---

## 12. Runtime Diagnostics and Logging

- **Reserved diagnostic slots, control-channel isolation, and bounded local-direct tracing**: `someipxctl` uses dedicated connection slots (up to 2 concurrent snapshots on reserved connections; up to 16 across app sessions) so diagnostic queries still succeed even when application session slots are full. State snapshots read the global session table first, visit `Shard[0..W]` sequentially one lock at a time without holding multiple shard locks simultaneously, aggregate real-time per-shard lock contention counters (`diagnostics.runtime_lock` totals plus per-shard `shards` breakdown) and atomic connection metrics, and serialize JSON after releasing all locks. State-changing control commands (`ReloadSecurity`, `PauseDomain`, `ResumeDomain`, `SetLogFilter`, and `TraceRequests { include_direct: true }`) are isolated from the read-only query path and rejected inside attached app sessions; they enforce caller UID checks (`--admin-uid`, defaulting to daemon euid), an optional dedicated `--admin-socket` (fixed `0600`), and `Authorizer::authorize`. When regular IPC slots are full, `serve_reserved` still dispatches control commands through the full `AdminPolicy` check so certificate reloads, domain pause/resume, live log tuning, or local-direct tracing never drop silently. When `someipxctl trace ... --include-direct` runs, the runtime marks the target service as direct-trace-paused (blocking new method direct grants and re-verifying inside `finish_direct_attachment`) and soft-drains only active method direct grants via `Event::DirectDetach { drain: true }`: caller SDKs immediately remove the direct method route so new local calls traverse the centralized path into `local` stage statistics while already-submitted in-flight RR/FF calls finish cleanly on the existing `socketpair` without injecting `Cancelled` errors (event direct grants stay intact). An RAII guard (`RuntimeTraceWindow`) guarantees that both normal expiry and abrupt `someipxctl` disconnect (`SIGINT`/`SIGKILL`) first clear only this window's pause flag via `compare_exchange`, re-run `maybe_propose_direct_for_service`, and drain pending direct attachments before releasing the single-observer trace lock to restore `DirectOnline`, recording `trace_pause` and `trace_resume` events in the Flight Recorder. Pausing a domain revokes its direct grants, stops business traffic, and waits for its SD worker to flush `StopOffer` and `StopSubscribe` before acknowledging, without affecting sibling domains or physical interface state; resuming re-proposes direct grants for ready local services and drains pending direct attachments.
- **Unified pluggable logging pipeline and runtime level control**: `crates/observability` provides a single logging frontend shared by `someipxd` and Rust/C SDKs, capturing wall-clock time, node-wide monotonic milliseconds (`mono_ms` from Linux `CLOCK_BOOTTIME` or macOS/QNX `CLOCK_MONOTONIC`), `pid`, and `tid` on the originating thread, with atomic pre-format level/prefix filtering, sanitization, and a 2048-byte limit. Output defaults to `stderr` (zero background threads and zero local files in SDK applications; bounded asynchronous queue in `someipxd` so a blocked `stderr` pipe never stalls workers). Explicit rotating file output (`[logging].file` / `[sdk.logging].file`, or `set_log_file` / `sx_set_log_file`) uses buffered batched writes on a bounded worker, while external log callbacks (Rust `set_log_handler` / `use_rust_log_facade`, C `sx_set_log_handler`) forward sanitized records directly to host frameworks (`ara::log`, DLT, `slog2`, or desktop tool UIs). Live daemon verbosity can be adjusted without restart via `someipxctl log level` (including optional timed auto-revert) and `log reset`.
- **In-memory protocol flight recorder**: `crates/runtime/src/flight_recorder.rs` maintains a fixed 1,024-event zero-disk-I/O ring buffer storing structured metadata only (monotonic sequence, dual `wall_unix_ms` / `mono_ms` timestamps, category, action, domain/protocol IDs, and bounded detail—never retaining payloads or keys) across domain transitions, service availability, SD peer reboots, subscriptions, direct grants/revokes, TP reassembly failures, and TLS/DTLS reload or handshake errors, exposed read-only via IPC `Command::FlightEvents` (`someipxctl events`).
- **Embeddable daemon host and native `sd_notify` readiness/watchdog**: `crates/daemon/src/server.rs` exposes `DaemonBuilder`, `DaemonHandle`, `DaemonReadyInfo`, and native Unix datagram `sd_notify` (supporting filesystem paths and Linux/Android `@abstract` sockets), delivering `READY=1` after config activation and IPC bind and `STOPPING=1` on graceful teardown. When `notify_systemd` is enabled with a positive `WATCHDOG_USEC` (and `WATCHDOG_PID` unset or equal to the current PID), or when an embedded host configures `DaemonBuilder::watchdog_interval`, the daemon checks `!stopping && CoreHealth::ready()` every `max(WATCHDOG_USEC / 2, 10 ms)` and emits `WATCHDOG=1` only while all registered critical tasks are `Running` and every timed reactor heartbeat is fresh (`HEALTH_STALE_AFTER`); any task failure or stale reactor stops `WATCHDOG=1` immediately (never blind-petting on an independent timer). `DaemonHandle::core_ready()` exposes the same readiness check for embedded Rust hosts. The `someipxd` CLI binary is a thin wrapper over `DaemonBuilder`.
- **Uniform protocol log format and configurable lock-free token-bucket rate limiting**: All production log sites use explicit module targets and flat `key=value` formatting (no Rust `Debug` structs or embedded JSON), with zero-padded hexadecimal SOME/IP identifiers (`svc=0x....`, `inst=0x....`, `method=0x....`, `event=0x....`, `eg=0x....`, `cli=0x....`, `ses=0x....`, `rc=0x..`). Low-frequency state transitions (SD peer reboot, route selection, subscription state changes, E2E state machine transitions) log directly, while high-frequency fault paths pass through configurable lock-free continuous token-bucket limiters (`RateLimiter` / `KeyedRateLimiter` in `crates/observability`) in two profiles—`protocol` (default `20/500ms`: 20-event burst, 2/s steady) and `data` (default `10/1000ms`: 10-event burst, 1/s steady)—reporting `suppressed=N` during storms and adjustable live via `[logging].rate_limit` / `[sdk.logging].rate_limit`, `SOMEIPX_LOG_RATE_LIMIT`, `someipxctl log rate-limit`, or the Rust/C SDK APIs.

---

## 13. Typed Business Payloads and Code Generation

Both `someipxd` and the SDK transfer opaque byte slices only; typed serialization is generated statically by `someipx-gen` in three layers:

1. **Schema (`.sidl`)**: Language-neutral enums, structs, and unions decoupled from Service IDs and wire rules, supporting `bool`, `uint8`–`uint64`, `int8`–`int64`, `float32`, `float64`, `string`/`string<N>`, `bytes`, `T[N]`, `T[]`, and 12-bit tagged TLV structs with `optional` fields.
2. **Wire profiles (`profiles.toml`)**: Project-wide endianness, alignment, string encoding, and length/selector widths (`--profile`, optional `--c-prefix`, and `--override` for bitfields or element bounds).
3. **Generated code & ownership**: Produces Rust code depending only on `someipx_wire::codec` and standalone C99 `.h`/`.c` files whose decoders transfer dynamic ownership to the output struct and clean up partial allocations automatically on error.

### 13.1 Application-Side E2E Protection

All 12 E2E profiles (`p04m`, `p07m`, `p08m`, `p44m`, plus `p04`, `p05`, `p06`, `p07`, `p08`, `p11`, `p22`, `p44`), sequence counters, and reception state machines execute inside the application SDK (`crates/sdk-rs/src/e2e.rs`), inherited automatically by the C99 SDK. `someipxd` validates config and cross-app `source_id` uniqueness only—it never parses E2E headers or computes CRCs while forwarding.

IPC and local direct `socketpair` frames carry real protected payloads. General profiles additionally carry an 8-byte `wire_prefix` (`message[8..16]`: Client ID, Session ID, Protocol Version, Interface Version, Message Type, Return Code); unprotected and method-profile members carry zero `wire_prefix` overhead. When forwarding general-profile remote calls, the daemon preserves `client_id`/`session_id` and captures the raw `wire_prefix` before return-code normalization so clients can detect wire tampering.

On connect, each session gets a unique non-zero `local_client_id` for local general-profile calls; remote general-profile `client_id`s are allocated from the domain pool only when declared. TCP/TLS `client_id`s recycle immediately on release; UDP/DTLS `client_id`s enter a monotonic cooldown (`>= 120s`, covering recent call timeouts plus margin) to avoid collisions with late replies.

Events and Field updates are protected once by the provider SDK (`client_id = 0`, monotonic non-zero `session_id`) and fanned out unchanged by the daemon (reusing shared TP segment buffers across UDP subscribers without recomputing CRCs). Each application owns its own receive windows and optional state machines; on call timeout, the SDK feeds `NoNewData` locally and returns `Timeout` + `e2e` immediately. See [Standards Conformance](standards.md#4-e2e-protection-scope) for exact wire coverage.

<!-- repository-only:start -->
<a id="protocol-core"></a>
## 14. Design target for a deterministic protocol core

The preceding sections describe the implementation. See the [migration handoff](progress.md#core-migration) for scope and sequence and [core validation](validation/local.md#core-checks) for acceptance. As each responsibility moves, integrate the resulting design into its owning section and remove duplication here. Keep the [product boundary](requirements.md#15-product-positioning-and-scope-boundaries), daemon, local direct transport, SDK-side E2E and communication semantics intact.

### 14.1 State machines and drivers

`someipx-protocol` is now established depending only on protocol data, pure computation, and `someipx-wire` (currently hosting microsecond monotonic time, protocol identities, association generations, and the SOME/IP-SD state machine `SdMachine`; later stages migrate service, subscription, Field, method, and direct-transport decisions). Live drivers, simulation and fuzzing run identical transitions. Drivers translate configuration and IPC into protocol inputs, perform network, authorization, queue and callback work and return outcomes. The core holds no sockets, descriptors, Tokio types, session senders or closures reading external state. It never calls system clocks, system randomness or logging backends. Keep the existing wire codecs and TP reassembler.

One owner mutates each state machine. Inputs include monotonic time, the event and relevant identities and generations. Return a bounded set of actions and the next deadline as needed. Use integer monotonic time precise enough for microsecond TP spacing, preserving protocol units and boundary behavior. Supply timing samples explicitly and keep production identity and security randomness separate. Use stable iteration wherever order affects packets or notifications. Admission, authorization, connection readiness and write outcomes are replay inputs.

Secure output capacity before producing actions. Under pressure, retain bounded obligations or reject the whole input before mutating state. Match completions by operation and relevant generation. Duplicate or obsolete completions may only release their own resources. Separate the protocol decision from its execution outcome so a queued write cannot advance transmission state.

### 14.2 SD transmission and subscriptions

For the `SdMachine` and `DiscoveryDriver` boundary see [§5.4](#54-deterministic-sd-state-machine-and-transport-driver-boundary). [§6](#6-event-publishsubscribe) describes event delivery and subscription lifetimes.

### 14.3 State ownership

| State | Decision owner | Execution boundary |
|---|---|---|
| Services and tokens | Domain registry combines sessions, provider intent, required capabilities and endpoints | Derive availability, offers and revocation from facts. Indexes must be rebuildable |
| Subscriptions and Fields | Aggregate application references by logical eventgroup and decide initial delivery from current network bindings | Provider SDK owns recovery values and E2E counters. Central caches accept only valid commits from the current provider |
| Methods | Domain call table for centralized traffic, caller SDK for direct traffic | Share terminal rules while keeping wait state, transmission progress and committed results distinct |
| Direct transport | Domain coordinator decides eligibility, SDKs install and revoke endpoints | Recheck session, policy and grant generations after endpoint creation. Revocation invalidates access immediately. Diagnostic draining preserves committed work |

Match responses using reception and full-write timestamps and retain peer, connection and identifier reuse isolation. Internal generations cannot distinguish delayed UDP packets with identical wire identities. Preserve identifier quarantine and exhaustion behavior. Only one of cancellation, timeout, disconnect, revocation and reply may claim completion. Reserve a result slot and retain committed results until taken or dropped. Evaluate FF local acceptance and RR response separately. Never replay committed calls after a path change.

### 14.4 Resources and workers

Build on [ByteBudget](../../crates/wire/src/budget.rs), [shard quotas and session admission](../../crates/runtime/src/global.rs) and queue permits. Release shared storage on the last reference and bound each subscriber's queue separately. Call termination releases the wait record's charges while retained results and payloads remain charged. Reserve capacity or independently signaled bounded pending work for admitted replies, results, revocation and cleanup.

The target is one fixed writer per shard, direct same-thread execution and bounded cross-thread submission without circular blocking waits. Close admission first. A concurrent operation must either register its shard for cleanup or be rejected. Recheck sessions before execution. Release names and identities after all affected shards acknowledge cleanup. A late command cannot revive a session. Handle worker failure through an explicit shutdown path that reclaims resources. Read diagnostic snapshots per shard with stated consistency boundaries. Cache routes only after measuring a benefit and revalidate service, authorization, subscription, network and security generations before dispatch.
<!-- repository-only:end -->
