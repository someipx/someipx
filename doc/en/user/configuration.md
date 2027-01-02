# Configuration Reference (`schema_version = 1`)

English | [简体中文](../../user/configuration.md)

[User Manual](README.md) · [Application API](api.md) · [Runtime & Troubleshooting](runtime.md)

someipx uses TOML to declare network domains, service interfaces, remote topologies, and security profiles. Configuration can be loaded globally by `someipxd` at startup or submitted per application during `Application::connect`. Validate multi-file configs offline before deployment with [`someipxctl config check FILE...`](cli.md#offline-configuration-validation-before-deployment).

---

## Reference Templates

When the peer broadcasts SOME/IP-SD Offers, the consumer only needs to declare the service and members it uses; without SD, specify the peer's static address and ports explicitly.

### Template 1: Local Loopback Development & Debugging
Ideal for local development and testing. Uses the loopback interface (`lo0` on macOS, `lo` on Linux) with SD and UDP methods enabled.

```toml
schema_version = 1

# 1. Network domain
[[domains]]
name = "local"
interface = "lo0"           # Use "lo" on Linux
address = "127.0.0.1"

# Service Discovery (SOME/IP-SD) multicast settings
[domains.discovery]
target = "224.224.224.245:30490"

# 2. Locally provided service
[[services]]
domain = "local"
service_id = 0x1234
instance_id = 1
major = 1
minor = 0
udp_port = 30501

[[services.methods]]
id = 1
transport = "udp"
fire_and_forget = false     # Request-Response (RR) method

[[services.events]]
id = 0x8001
transport = "udp"
groups = [1]
```

### Template 2: Cross-ECU Ethernet with TLS Security
For physical Ethernet communication between two ECUs using TCP and TLS.

```toml
schema_version = 1

[[domains]]
name = "vehicle_ethernet"
interface = "eth0"
address = "192.168.1.10"
client_id_prefix = { value = 0x12, bits = 8 } # Fix top 8 bits to 0x12; daemon allocates bottom 8 bits

# Security profile
[[security_profiles]]
name = "tls_profile"
trust_file = "/etc/someipx/certs/ca.pem"
certificate_file = "/etc/someipx/certs/node.crt"
private_key_file = "/etc/someipx/certs/node.key"
server_name = "ecu.vehicle.local"

# Locally provided TLS service
[[services]]
domain = "vehicle_ethernet"
service_id = 0x5678
instance_id = 1
major = 1
tcp_port = 30601
security = "tls_profile"

[[services.methods]]
id = 1
transport = "tls"
fire_and_forget = false

# Remote service dependency
[[remote_services]]
address = "192.168.1.20"
domain = "vehicle_ethernet"
service_id = 0x9abc
instance_id = 1
major = 1
tcp_port = 30602
security = "tls_profile"
[[remote_services.methods]]
id = 1
transport = "tls"
```

---

## Validation Rules and Lifecycle

1. **Multi-source merge with conflict detection**: `someipxd` accepts multiple `--config FILE` arguments, and each application can submit its own config at connect time. All sources are merged and validated together. Conflicting definitions for the same key are rejected—**later files never silently overwrite earlier ones**.
2. **Strict schema**: Files must be UTF-8. Unknown fields are rejected at every table level so typos fail fast rather than being silently ignored.
3. **Atomic port reservation**: When activating config, the daemon binds all declared endpoints. If any port is already occupied, the entire config load rolls back atomically.
4. **Path resolution**: Certificate paths (`trust_file`, `certificate_file`, etc.) are opened by `someipxd`. Use absolute paths on target ECU deployments to avoid working-directory ambiguity.

---

## Node-Wide Logging Configuration
<a id="node-wide-logging-configuration"></a>

Startup logging is configured directly in the unified deployment TOML (`schema_version = 1`) and validated offline by `someipxctl config check`. When omitted, both `someipxd` and Rust/C SDKs emit single-line structured logs to `stderr` with no implicit local files or background SDK logging threads:

- **Daemon logging (`[logging]`)**: Placed in any TOML file loaded via `someipxd --config <FILE>` (applies to daemon deployment files only; top-level `[logging]` in an application-attached config is ignored by `someipxd` so daemon and apps can safely share one TOML):

```toml
[logging]
level = "info"                              # off | error | warn | info | debug | trace
filters = { "network.sd" = "debug" }        # Per-target prefix overrides
file = "/var/log/someipx/someipxd.log"      # Optional; defaults to stderr
max_bytes = 16777216                        # Optional; per-file limit (>= 64 KiB, requires file)
keep_files = 3                              # Optional; rotated file count 1..64 (requires file)
rate_limit = "protocol=20/500ms,data=10/1s" # Optional; supports off / default / BURST/INTERVAL
```

- **Application logging (`[sdk.logging]`)**: Placed under `[sdk]` in an application TOML using the same keys; parsed locally by the SDK and stripped before attaching to `someipxd`. If an external log handler is already installed, `[sdk.logging].file` does not override it.
- **Environment overrides**: `SOMEIPX_LOG` (e.g. `SOMEIPX_LOG=warn,network.sd=debug,sdk.call=trace`) and `SOMEIPX_LOG_RATE_LIMIT` (e.g. `off` or `protocol=30/250ms,data=10/1s`) take precedence over config files for quick troubleshooting.
- **Live control and external frameworks**: Adjust daemon verbosity and rate limits live via `someipxctl log level` / `log rate-limit` / `log reset`. Use `set_log_handler` / `use_rust_log_facade` / `set_log_file` / `set_log_level` / `set_log_filter` / `set_log_rate_limit` in Rust, or `sx_set_log_handler` / `sx_set_log_file` / `sx_set_log_level` / `sx_set_log_filter` / `sx_set_log_rate_limit` in C to connect `ara::log`, DLT, QNX `slog2`, diagnostic tool UIs, or an explicit rotating file (see [Application API](api.md#embedding-hooks-rust-and-c)).
- See [Logs and Diagnostics](runtime.md#logs-and-diagnostics) for log format and tracing guidance.

---

## Core Schema Reference

### 1. Network Domains: `[[domains]]`

| Field | Type | Required / Default | Description & Constraints |
| --- | --- | --- | --- |
| `name` | string | Required | Unique domain identifier (e.g., `"can_gw"`, `"infotainment"`) referenced by services |
| `interface` | string | Required | OS network interface name; for VLANs, create the OS subinterface first (e.g., `eth0.100`) and use its name and address |
| `address` | string | Required | Local unicast IPv4/IPv6 address on that interface |
| `client_id_prefix` | table | `{ value = 0, bits = 0 }` | High-bit Client ID prefix for isolating Client ID spaces across ECUs |
| `tp_reassembly_timeout_ms` | integer | `1000` | Timeout (ms) while waiting for subsequent UDP TP segments |
| `tp_separation_time_us` | integer | `0` | Minimum inter-segment pacing delay (`0..=1_000_000` µs, `PRS_SOMEIP_00731`) for outbound UDP/DTLS TP bursts; `0` preserves full-rate batched transmission |
| `multicast_ttl` | integer | Optional | Outbound multicast hop limit (`1..=255`, IPv4 `IP_MULTICAST_TTL` / IPv6 `IPV6_MULTICAST_HOPS`) for SD and application transport sockets; OS default when omitted |
| `discovery` | table | Optional | SOME/IP-SD settings; omit for purely static communication |
| `socket_buffers` | table | Optional | Requested OS send/receive socket buffer sizes for application transport sockets |
| `tcp_keepalive` | table | Optional | TCP/TLS keepalive settings and optional Linux `TCP_USER_TIMEOUT` dead-peer timeout |
| `qos` | table | Optional | Default domain-level DSCP and Linux `SO_PRIORITY` QoS markings |

#### `[domains.socket_buffers]` Application Transport Socket Buffers

If UDP bursts cause kernel receive-queue drops, raise the domain's UDP receive buffer request (for example, to 2 MiB):

```toml
[domains.socket_buffers]
udp_receive_bytes = 2097152
```

| Field | Default when omitted | Scope |
| --- | --- | --- |
| `udp_receive_bytes` | Requests 1 MiB | UDP/DTLS receive (including data multicast) |
| `udp_send_bytes` | Requests 1 MiB | UDP/DTLS send |
| `tcp_receive_bytes` | OS-managed | TCP/TLS receive |
| `tcp_send_bytes` | OS-managed | TCP/TLS send |

Each field accepts `1..=2147483647` bytes and applies per socket. Actual sizes are determined by the OS; if the OS rejects `setsockopt`, the endpoint/connection fails to establish. Restart `someipxd` after changing buffer settings. This table does not affect SD sockets, local IPC, or SOME/IP segmentation boundaries.

Check effective requested values with [`someipxctl config check`](cli.md#offline-configuration-validation-before-deployment) (`null` means OS-managed). If multiple files declare the same domain name, their buffer settings must match.

After startup, [check UDP/DTLS diagnostics](runtime.md#udp-socket-diagnostics) to verify the assigned buffers.

#### `[domains.tcp_keepalive]` TCP/TLS Dead-Peer Detection

Configure TCP keepalive timers and optional Linux `TCP_USER_TIMEOUT` to detect silent peer power-off or severed links on both accepted server sockets and outbound client sockets:

```toml
[domains.tcp_keepalive]
enabled = true
idle_secs = 5            # Idle time before first keepalive check (1..=86400 s)
interval_secs = 2        # Interval between keepalive retries (1..=86400 s)
probes = 3               # Retry count before declaring the peer dead (1..=127)
user_timeout_ms = 10000  # Optional (Linux only): TCP_USER_TIMEOUT (1..=86400000 ms)
```

Omit this table to leave OS defaults untouched. Setting `idle_secs`, `interval_secs`, or `probes` requires `enabled = true`; `user_timeout_ms` can be set independently even when `enabled = false` and applies to all TCP/TLS sockets in that domain. Setting `user_timeout_ms` on non-Linux platforms returns `Unsupported` rather than silently ignoring the setting.

#### Multicast Hop Limit (`multicast_ttl`) and Outbound TP Pacing (`tp_separation_time_us`)

- **`multicast_ttl`** (`1..=255`, optional): Applied to both SOME/IP-SD and UDP/DTLS data multicast sockets (`IP_MULTICAST_TTL` on IPv4, `IPV6_MULTICAST_HOPS` on IPv6). Set `1` to keep multicast on the local L2 segment or raise it when traversing L3 automotive gateways.
- **`tp_separation_time_us`** (`0..=1_000_000`, default `0`): Enforces a minimum inter-segment spacing in microseconds (`PRS_SOMEIP_00731`) when sending multi-segment UDP/DTLS SOME/IP-TP payloads so fast ECUs do not overrun constrained receivers. Overrides follow `member > service > domain` across `[[domains]]`, `[[services]]` / `[[remote_services]]`, and UDP/DTLS `methods` / `events` (explicitly rejected on pure TCP/TLS services or members). Distinct services sharing a UDP/DTLS port or client association may configure different values without blocking `0 µs` unpaced messages on the same writer (`0` keeps full-rate transmission and Linux `sendmmsg` batching).

#### `[domains.qos]` and Service-Level QoS

Configure `dscp` (`0..=63`, mapped to IPv4 `IP_TOS` / IPv6 `IPV6_TCLASS` as `dscp << 2`) and `so_priority` (`0..=2147483647`, mapped to Linux `SO_PRIORITY` for 802.1Q VLAN PCP egress) separately for SD and data transports. Setting `so_priority` on non-Linux platforms returns `Unsupported` rather than silently ignoring the option.

```toml
[domains.qos.discovery]
dscp = 48
so_priority = 6

[domains.qos.transport]
dscp = 26
so_priority = 3

[domains.qos.udp]
dscp = 34 # overrides transport.dscp, inherits so_priority = 3
```

Services may declare `[services.qos]` or `[remote_services.qos]` to override the domain defaults for that transport. Provided services sharing a port within the same domain must agree on their effective QoS; outbound client associations isolate sockets with distinct QoS markings.

#### `[domains.discovery]` Service Discovery & Subscriber Addresses

`target` is the multicast group address and destination port (same IP family as `address`). By default the daemon sends and receives SD on that same port. Set `local_port` only for asymmetric test setups (both ports `1..=65535`; differing ports emit a non-standard port warning but are allowed). Omitting `find` causes clients to wait passively for Offers without sending Finds.

By default, providers only deliver events to the source IP of the incoming Subscribe datagram (with the port specified in the Endpoint Option). If a tester subscribes from one IP but receives notifications on another, list the second IP in `allowed_subscriber_addresses` (exact IPs only—no ports, CIDRs, or wildcards; same IP family; cannot be the provider's own IP, unspecified, or IPv4 broadcast). Client-requested multicast destinations must also be listed individually; fixed server-configured multicast endpoints do not need to be repeated here.

```toml
[domains.discovery]
target = "239.255.43.78:30490"
allowed_subscriber_addresses = ["192.0.2.42"] # Only when that address is legitimately used to receive events

[domains.discovery.offer]
initial_delay_min_ms = 0
initial_delay_max_ms = 100     # Upper bound of random initial wait
cyclic_offer_ms = 1000         # Main-phase cyclic Offer period (ms, 0..=86400000; 0 = silent Main Phase, passive Find responder only)

[domains.discovery.find]
initial_delay_min_ms = 0
initial_delay_max_ms = 100

[domains.discovery.subscription]
retry_delay_ms = 500           # Retry interval when Subscribe ACK is missing
retry_max = 3                  # Maximum retries
```

#### `[domains.protocol]` Domain Protocol Interoperability Options
<a id="domain-protocol-interoperability-options"></a>

To support TC8 interoperability checks out of the box, two receive options default to compatibility mode and can be tightened to strict AUTOSAR R24-11 mode explicitly:
- `find_without_unicast_flag`: How to handle a Find with Unicast Flag `0`. Default `"multicast_reply"` (reply via multicast Offer); set `"ignore"` to follow strict R24-11 (`PRS_SOMEIPSD_00843`).
- `someip_receive_return_code`: How to decode non-SD return codes. Default `"low_6_bits"` (ignore top 2 bits); set `"full_byte"` to enforce strict R24-11 full-byte checking (`PRS_SOMEIP_00187`).

```toml
[domains.protocol]
find_without_unicast_flag = "ignore"
someip_receive_return_code = "full_byte"
```

---

### 2. Locally Provided Services: `[[services]]`

| Field | Type | Required / Default | Description |
| --- | --- | --- | --- |
| `domain` | string | Required | Owning domain name |
| `service_id` | integer | Required | Service ID (`1..=65533`) |
| `instance_id` | integer | Required | Instance ID (`1..=65534`) |
| `major` | integer | Required | Major version (`0..=254`) |
| `minor` | integer | `0` | Minor version |
| `udp_port` | integer | Optional | Local UDP listening port (required when using UDP/DTLS) |
| `tcp_port` | integer | Optional | Local TCP listening port (required when using TCP/TLS) |
| `ttl_seconds` | integer | `3` | Offer TTL in seconds |
| `security` | string | Optional | Referenced security profile name (required for TLS/DTLS) |
| `groups` | int array | Derived from events | Declared on each event's `groups`; Field notifiers inherit their event's groups |
| `methods` | table array | Empty | Method declarations |
| `events` | table array | Empty | Event declarations |
| `fields` | table array | Empty | Field declarations |
| `offer_timing` | table | Domain `discovery.offer` | Per-field overrides of the domain Offer schedule (supports `cyclic_offer_ms = 0`) |
| `tp_separation_time_us` | integer | Domain default | Optional service-level UDP/DTLS TP inter-segment spacing (`0..=1000000` µs; rejected on pure TCP/TLS services) |
| `multicast_groups` | table array | Empty | Per-eventgroup multicast endpoint and subscriber threshold |
| `static_subscribers` | table array | Empty | Per-eventgroup static notification targets |

Usually you only set `groups` on individual events. If you also specify top-level `groups` on the service, it must match the set of event-referenced groups exactly with no duplicates. A Field's notifier counts under its referenced event's groups; static multicast endpoints cannot declare empty groups.

To override only one service's cyclic announcement interval:

```toml
[services.offer_timing]
cyclic_offer_ms = 1500
```

Unspecified fields inherit from `[domains.discovery.offer]` and then built-in defaults. When SD is enabled:
- For `cyclic_offer_ms > 0`, `ttl_seconds * 1000` must be at least the effective `cyclic_offer_ms` (`PRS_SOMEIPSD_00356`);
- For `cyclic_offer_ms = 0` (`PRS_SOMEIPSD_00421` / `00422`, silent Main Phase with no periodic multicast Offers after Initial Wait and Repetition Phase, responding passively to incoming `FindService`), `ttl_seconds` must be infinite (`16777215` / `0xFFFFFF`) so consumer leases do not expire silently.

#### Automatic SOME/IP-TP Segmentation
All UDP/DTLS methods, events, and fields enable SOME/IP-TP automatically:
- **Sender**: Payloads `<= 1400` bytes go as a single UDP datagram; larger payloads automatically segment into 1,392-byte TP segments.
- **Receiver**: Automatically handles bounded out-of-order segments and delivers complete reassembled payloads to applications.
- **Zero configuration by default, fine-grained optional pacing**: No manual MTU, TP flag, or segment size tuning is required; when targeting receivers with tight buffers, set `tp_separation_time_us` at the domain, service, or UDP/DTLS member level (`member > service > domain`). Distinct services sharing a UDP/DTLS port may use different pacing intervals without leaking delay to `0 µs` services.

#### `[[services.fields]]` Field Definitions
```toml
[[services.fields]]
getter = 2                    # Referenced RR Method ID (optional)
setter = 3                    # Referenced RR Method ID (optional)
notifier = 0x8002             # Referenced Event ID (optional)
```
- Every Field must define at least one of `getter`, `setter`, or `notifier`.
- SDK APIs identify fields by method/event IDs; an optional non-empty `name` (unique within the service) may be added for readability.

---

#### Enabling End-to-End Protection for Members
<a id="enabling-end-to-end-protection-for-members"></a>

Example: a client protecting a large-payload UDP method while distinguishing multiple callers:

```toml
[[remote_services.methods]]
id = 1
transport = "udp"

[remote_services.methods.e2e]
profile = "p07m"
data_id = 0x00010001
source_id = 17
min_data_length = 192
max_data_length = 524288
max_delta_counter = 1
```

E2E protection and verification execute inside the application SDK across remote, centralized local, and local direct paths—no separate IPC profile is needed. Providers declare the same wire format under `services.methods.e2e`. Each calling client uses its own 28-bit `source_id`, which the server reads from incoming requests. The example length range is **24 bytes to 64 KiB including the E2E header**. Lengths and `offset` are in **bits** and must be byte-aligned. Method-specific profiles measure `offset` from the start of the payload (default `0`). General profiles measure `offset` and length starting at Client ID (`message[8..]`), with default offset `64` bits (explicit values must be `>= 64` and a multiple of 8). For example, P04 has a 12-byte header, so protecting a 1-byte payload uses `data_length = 168` (`8` SOME/IP header bytes + `12` E2E header bytes + `1` payload byte). At default offsets both profile families place the E2E header immediately after Return Code, but their CRC coverage differs—see [Standards Conformance](../standards.md#4-e2e-protection-scope).

- **Profiles**: General members support `p04`, `p05`, `p06`, `p07`, `p08`, `p11`, `p22`, `p44`. Methods additionally support `p04m`, `p07m`, `p08m`, `p44m`. Events cannot use method profiles.
- **Data IDs**: `p22` uses `data_id_list` (16 bytes indexed by counter) instead of `data_id`. `p11` requires both `data_id` and `data_id_mode = "both"` (16-bit) or `"nibble"` (12-bit, with 4 bits on the wire). Both compact profiles reserve two full bytes for the header.
- **Length & counters**: Use `data_length` for fixed length or `min_data_length` + `max_data_length` for variable length (do not mix). `p05`, `p11`, and `p22` are fixed-length. Method ranges must accommodate requests, normal responses, and error details. `max_delta_counter` sets the maximum counter jump between consecutive valid frames.
- **Receive policy**: Methods default to `on_error = "reply"` (handler is not invoked on check failure; FF calls send no error reply). `"deliver"` passes payload bytes and check status to the handler. If request integrity fails and no trusted counter exists, the server replies with an empty-payload `E_E2E`; when fixed length/offset prevents protecting empty error details, the automatic reply preserves the E2E return code without an E2E header.
- **Reception state machine**: Add `e2e.state_machine` with `window_size_*`, `min_ok_state_*`, and `max_error_state_*` (`init`, `valid`, `invalid`), where `min_ok + max_error <= window_size`. Optional booleans `clear_to_invalid`, `transit_to_invalid_extended`, and `combined_no_data_init_count` control history clearing on Invalid, early invalidation during Init, and shared NoData/Init counting. Omit `state_machine` for single-frame checks only.

Declare event and field E2E under `events.e2e` and `fields.e2e` identically on provider and consumer sides (for Fields, either share one `fields.e2e` block or attach per Getter/Setter/Notifier member—never both). Inspect effective `protected_region`, offsets, lengths, and source IDs with `someipxctl config check FILE...`.

### 3. Remote Service Dependencies: `[[remote_services]]`

In an SD-enabled `local` domain, this consumer declares only UDP method `1` with no static route—traffic is sent only after a version-compatible Offer advertising a UDP endpoint arrives:

```toml
[[remote_services]]
domain = "local"
service_id = 0x1234
instance_id = 1
major = 1
minor = 0
methods = [{ id = 1, transport = "udp" }]
```

`minor` is the minimum acceptable minor version (default `0`). Declare `methods`, `events`, `fields`, and `groups` just like local services; `ttl_seconds` sets dynamic subscription TTL.

Without SD, you must provide the peer's unicast `address` and transport port (`udp_port` or `tcp_port`), as in Template 2 above. With SD enabled, dynamic consumers omit endpoint hints (and even if template ports are present, calls wait for and use the Offer's advertised endpoints). Static notification receivers (`static_subscription`) still require peer address and port. Provider-side settings (`offer_timing`, `multicast_groups`, `static_subscribers`) belong exclusively in `[[services]]`.

---

### 4. Security Profiles: `[[security_profiles]]`
<a id="4-security-profiles-security_profiles"></a>

Defines credentials for TLS (over TCP) and DTLS (over UDP):

```toml
[[security_profiles]]
name = "profile_ecu_sec"
trust_file = "/etc/someipx/certs/ca.pem"               # Trusted CA bundle
server_name = "gateway.ecu.internal"                  # Expected peer identity hostname/IP
crl_file = "/etc/someipx/certs/issuer.crl"            # Optional: PEM CRL from issuing CA
certificate_file = "/etc/someipx/certs/node.crt"      # Certificate chain (server or mTLS client)
private_key_file = "/etc/someipx/certs/node.key"      # Unencrypted PEM key (mutually exclusive with private_key_uri)
# private_key_uri = "pkcs11:token=ecu;object=someip"  # Optional: OpenSSL 3 OSSL_STORE URI
# openssl_providers = ["pkcs11"]                      # Optional: extra OpenSSL 3 providers (max 16)
# openssl_property_query = "?provider=pkcs11"         # Optional: OSSL_STORE property query
require_client_auth = true                            # Optional: enforce mTLS on TLS and DTLS servers
allowed_client_names = ["client-a.ecu.internal"]      # Optional: allowed client SAN/host/IP names (requires require_client_auth)
handshake_timeout_ms = 5000                           # Handshake timeout (ms)
```

Consumers always verify certificate chain, validity dates, and hostname/IP identity. Setting `require_client_auth = true` requires server identity (`certificate_file` plus `private_key_file` or `private_key_uri`), and servers enforce the same chain, validity, optional CRL, and `allowed_client_names` checks for clients on both TLS and DTLS. `private_key_uri` loads private keys non-interactively (`UI_null()`) via OpenSSL 3 `OSSL_STORE` (for provider-managed or PKCS#11 HSM keys) and is mutually exclusive with `private_key_file`; `file:` URIs enforce the same regular-file check (rejecting FIFOs, devices, directories, and non-local authorities) and 4 MiB size limit as `private_key_file`. When `crl_file` is set, unreadable or malformed CRLs fail load or roll back reload. Rotate certificates, CAs, or CRLs online via `SIGHUP` or [`someipxctl security reload`](cli.md): a successful reload bumps `context_generation` and resets existing secure connections so they rebuild under the new context; only a failed reload rolls back without disturbing existing contexts or in-flight connections.

> [!CAUTION] Security Constraints
> - Certificate and key files must be regular files (FIFOs and device files are rejected); recommended mode is `0600`.
> - Private keys must not be passphrase-encrypted (the daemon does not prompt interactively).
> - On TLS/DTLS handshake failure, **the connection is terminated immediately and never downgrades to plaintext**.

### 5. Daemon Deployment Resource Limits and Per-Session Isolation: `[runtime]`

An optional top-level `[runtime]` table may be declared only in `someipxd` startup deployment configurations to bound node-wide centralized memory and isolate noisy local applications. **Any application submitting `[runtime]` during IPC `Attach` is rejected immediately**, regardless of `--lock-platform-config`.

```toml
[runtime]
max_sessions = 128                     # Local application and proxy session ceiling (1..=1024, default 128)
centralized_memory_bytes = 67108864    # Shared centralized path byte budget (65536..=1073741824, default 64 MiB)
max_session_memory_bytes = 8388608     # Per-local-session centralized memory cap (4096..=centralized_memory_bytes, default 8 MiB)
max_session_pending_calls = 4096       # Per-local-session pending centralized call cap (1..=65536, default 4096)
```

When a session hits `max_session_pending_calls`, new centralized calls return `ResourceExhausted`; `max_session_memory_bytes` is shared across that session's pending centralized calls, queued publications, and retained Field values. Sibling applications keep their own session limits while sharing the global `centralized_memory_bytes` pool. Use `someipxctl config check` to inspect the merged `[runtime]` settings offline. After an application disconnects, any still-referenced publication batch or shared Field slice holds its session credit until its final reference drops.

When multiple domains share a shard, each domain is bounded by its own fixed publication backlog cap (2,048 entries and 6 MiB, allowing one oversized item up to 8 MiB when that domain's queue is empty) in addition to the shard ceiling; exceeding either ceiling returns `ResourceExhausted` directly without borrowing from or evicting sibling domains.

### 6. SDK Thread Pool Sizing: `[sdk]`

Applications can tune per-instance worker pool sizes (each `1..=16`) in the `[sdk]` TOML table consistently across Rust and C SDKs:

```toml
[sdk]
control_timeout_ms = 2000
io_workers = 1
control_workers = 1
business_workers = 1
subscription_workers = 1
```
