# someipxctl CLI Reference

English | [简体中文](../../user/cli.md)

[User Manual](README.md) · [Runtime & Troubleshooting](runtime.md) · [Application API](api.md)

Use `someipxctl config check` to validate configuration offline before deployment; once the daemon is running, use `status` to inspect runtime state, `events` to dump recent in-memory protocol events, and `trace` to sample per-stage request latency.

> [!NOTE] Scope
> `someipxctl status`, `events`, and `trace` (without `--include-direct`) are read-only queries. `security reload`, `domain pause/resume`, `log level/rate-limit/reset`, and `trace --include-direct` modify live daemon state and are checked against `--admin-uid` and the optional `--admin-socket`, never sharing the read-only diagnostic path. `--admin-socket` is fixed at `0600` for `root` or same-UID system management processes; to allow another non-root process (such as upper-layer state management or key management) to run these commands, reuse `--socket` (with `--socket-mode` / `--socket-group`) and allow its UID via `--admin-uid`. Start, stop, and restart `someipxd` via your execution manager (such as AUTOSAR AP `ara::exec`), OS process manager (such as `systemd`), or `SIGINT` / `SIGTERM`.

Run the commands below from the SDK package root; the binary is under `bin/` and does not need to be on `PATH`.

---

## Command Summary

```text
someipxctl config check FILE...
someipxctl [--socket PATH] [status]
someipxctl [--socket PATH] events [--domain DOMAIN] [--category CAT] [--limit 1..1024]
someipxctl [--socket PATH] trace SERVICE METHOD SECONDS [--include-direct]
someipxctl [--socket PATH] security reload
someipxctl [--socket PATH] domain pause DOMAIN
someipxctl [--socket PATH] domain resume DOMAIN
someipxctl [--socket PATH] log level SPEC [--filter TARGET=LEVEL ...] [--duration 1..3600]
someipxctl [--socket PATH] log rate-limit SPEC [--duration 1..3600]
someipxctl [--socket PATH] log reset
someipxctl --help
```

| Command / Flag | Description | Default / Notes |
| --- | --- | --- |
| `config check FILE...` | Merge and validate 1–64 deployment config files and print formatted JSON | Offline (no daemon connection); omits private key paths and URIs |
| `status` (optional) | Fetch the daemon's current runtime snapshot as JSON | Writes to stdout; read-only |
| `events [--domain D] [--category C] [--limit N]` | Dump recent structured protocol events from the daemon's in-memory flight recorder (JSON) | Read-only; defaults to `--limit 64`, 1,024-event bounded ring buffer, zero payload/key retention; `category` accepts `domain`/`sd`/`subscription`/`direct`/`tp`/`security`/`session` |
| `trace <SERVICE> <METHOD> <SECONDS> [--include-direct]` | Run timed latency sampling for a specific service and method | Window 1–60 seconds; prints summary JSON on completion; read-only by default, checked against `--admin-uid` / `--admin-socket` when `--include-direct` is set |
| `security reload` | Atomically reload configured certificates, keys, and CRLs | Protected by `--admin-uid` / `--admin-socket`; on success, bumps context generation and resets existing secure connections to rebuild; on failure, rolls back leaving existing contexts and in-flight connections untouched |
| `domain pause <DOMAIN>` | Pause SD and service traffic for one domain (flushing `StopOffer`/`StopSubscribe`) | Checked against `--admin-uid` / `--admin-socket`; leaves sibling domains and NIC state unchanged |
| `domain resume <DOMAIN>` | Resume a previously paused domain to re-discover, re-offer, and re-subscribe | Checked against `--admin-uid` / `--admin-socket`; stays offline if the physical interface is down |
| `log level <SPEC> [--filter TARGET=LEVEL ...] [--duration SECONDS]` | Update daemon log level and target prefix filters live without restart | Checked against `--admin-uid` / `--admin-socket`; optional `--duration` (1–3600 s) auto-reverts to startup filters |
| `log rate-limit <SPEC> [--duration SECONDS]` | Update high-frequency fault log token-bucket rate limits live (e.g., `off`, `default`, `20/500ms`, `protocol=30/250ms,data=10/1s`) | Checked against `--admin-uid` / `--admin-socket`; optional `--duration` (1–3600 s) auto-reverts to startup limits |
| `log reset` | Cancel any temporary override and restore startup daemon log filters and rate limits | Checked against `--admin-uid` / `--admin-socket` |
| `--socket PATH` | Daemon local Unix socket (or `--admin-socket`) path | Default `/tmp/someipxd.sock`; place in a restricted directory (e.g. `0750`/`0700`) |
| `--help` | Print CLI usage help | Exits after printing |

---

## Offline Configuration Validation Before Deployment
<a id="offline-configuration-validation-before-deployment"></a>

Start by checking the bundled example; for multi-file deployments, pass all files in any order:

```sh
bin/someipxctl config check examples/sdk-example.toml
```

In the JSON output:
- `services` shows local service eventgroups, service ports, and effective merged `offer_timing`;
- `remote_services` shows remote dependencies: `static_direct` lists peer addresses and ports, while dynamic discovery (`wait_for_offer`) shows `ports: null` until an Offer arrives (`configured_ports` is only a template hint, not an active destination);
- Each domain's `discovery` shows local SD port, multicast target, and Find/subscription timing, emitting `warnings` if asymmetric test ports are used;
- Each domain's `socket_buffers` shows requested application transport socket buffer sizes (`null` means OS-managed; actual kernel-adopted values are not queried here).
- Each domain's `tcp_keepalive`, `multicast_ttl`, and `tp_separation_time_us` show the validated dead-peer detection, multicast hop limit, and TP segment pacing settings.
- Each domain's and service's `qos` shows the effective merged `dscp` and `so_priority` settings (`discovery`, `udp`, `tcp`).

This command checks TOML syntax, cross-file references, and conflicts only. It does not open sockets, inspect local network interfaces, or load TLS certificates; port reservation and certificate loading happen when the daemon loads the configuration.

## Common Usage

### 1. Inspecting Daemon Status

Run `status` (or omit the subcommand) to inspect the runtime snapshot:

```sh
bin/someipxctl --socket /tmp/someipxd.sock status
```

#### Extracting Fields with `jq`
Top-level output sits under `Ok.Snapshot.value`:

```sh
# Verify core components and event loops are ready
bin/someipxctl status | jq -e '.Ok.Snapshot.value.core_ready == true'

# Check active application sessions and in-flight requests
bin/someipxctl status | jq '.Ok.Snapshot.value | {applications, pending_calls}'

# Inspect physical endpoints and online state per network domain
bin/someipxctl status | jq '.Ok.Snapshot.value.diagnostics.domains'
```

---

### 2. Per-Stage Request Latency Profiling (`trace`)

Profile high latency or bottlenecks without editing application code or enabling debug logs:

```sh
# Sample service 0x6a61, method 1 for 10 seconds (read-only by default; leaves direct channels untouched)
bin/someipxctl --socket /tmp/someipxd.sock trace 0x6a61 1 10 > trace.json

# Temporarily pause local method direct transport for service 0x6a61 so local calls are captured in `local` stage stats
# (requires admin authorization; connect to --admin-socket when configured)
bin/someipxctl --socket /tmp/someipxd-admin.sock trace 0x6a61 1 10 --include-direct > trace.json
```

Numeric IDs accept decimal or `0x`-prefixed hexadecimal. When the window ends, extract percentiles and the slowest samples:

```sh
jq '.Ok.Snapshot.value | {complete, incomplete, dropped, stages_us, slowest}' trace.json
```

#### Key Output Fields
- `complete`: Requests that completed all tracked stages.
- `incomplete`: Requests still in flight or missing stages when the window closed.
- `dropped`: Requests omitted after hitting the 4,096-sample limit for that category.

Top-level statistics cover inbound network requests; `local` separately reports same-node calls **forwarded through the daemon's centralized data lane** to a local SDK provider. Both categories have independent sample limits. Local timing starts when the daemon begins handling the request and ends when the reply enters the caller's IPC queue (excluding caller callback execution), so it is not full application-to-application RTT.

> [!NOTE] Local Direct Calls and `--include-direct` Bounded Sampling
> By default, same-node calls running over local direct transport (`socketpair`) bypass `someipxd` and do not appear in `local` stats. To profile those calls without modifying or rebuilding applications, pass `--include-direct`:
> - Because `--include-direct` temporarily alters active direct routing, it requires administrative authorization (`--admin-uid`, optional `--admin-socket`, and `Authorizer`), rejects unauthorized callers with `NotOwner`, and remains available through reserved slots or `--admin-socket` when regular IPC slots are full;
> - On window start, the daemon pauses new method direct grants for the target `service_id` and revokes active method direct grants directly (closing their `socketpair`s so in-flight direct calls terminate cleanly on socket close, while leaving event direct subscriptions intact), routing new local method calls through the centralized path into `local` stage metrics;
> - Whether the window expires normally or `someipxctl` disconnects early (`SIGINT`/`SIGKILL`), when the sampling window ends the daemon immediately lifts the pause, re-proposes direct channels back to `DirectOnline`, and records `trace_pause` / `trace_resume` in the in-memory flight recorder (`events --category direct`);
> - Without `--include-direct`, check `direct.active_grants` in `someipxctl status` or inspect `sdk.direct` / `sdk.call` application logs.

- `stages_us`: P50, P95, and P99 latencies per stage in microseconds across complete requests.
- `slowest`: Detailed per-stage breakdown for the 8 slowest requests.

#### Stage Timing Boundaries

```mermaid
flowchart LR
    NetRecv["Network Recv"] -->|receive_to_ipc| DaemonIPC["Daemon IPC Write"]
    DaemonIPC -->|ipc_to_sdk| SDKDec["SDK Decode"]
    SDKDec -->|sdk_to_callback| AppCB["App Callback"]
    AppCB -->|callback_to_submit| RespSub["Submit Reply"]
    RespSub -->|submit_to_write| SDKWrite["SDK IPC Write"]
    SDKWrite -->|write_to_daemon| DaemonRecv["Daemon Match Reply"]
    DaemonRecv -->|daemon_to_writer| NetQueue["Network Queue"]
    NetQueue -->|network_write| NetSent["Network Sent"]
```

| Stage Field | Start → End | Common Bottlenecks |
| --- | --- | --- |
| `receive_to_ipc` | Complete network frame received (including TP reassembly) → daemon ready to write IPC | Deserialization, large TP reassembly, or IPC queue pressure |
| `ipc_to_sdk` | Daemon IPC write → SDK IPC frame decoded | Inter-process scheduling latency or CPU contention |
| `sdk_to_callback` | SDK decoded request → application callback starts | Busy SDK application callback lane |
| `callback_to_submit` | Application callback starts → response submitted (including deferred replies) | **Most common bottleneck**: slow application logic, blocking file I/O, or peripheral waits |
| `submit_to_write` | Reply submitted → SDK starts IPC write | Result encoding and local send queueing |
| `write_to_daemon` | SDK IPC write → daemon matches pending call | Local IPC write scheduling |
| `daemon_to_writer` | Daemon matches reply → handed to network writer task | Daemon routing dispatch |
| `network_write` | Network writer starts → socket write succeeds | Physical link congestion or full peer TCP window |

---

### 3. Querying In-Memory Protocol Flight Events (`events`)

The daemon maintains a bounded in-memory ring buffer (1,024 events, zero disk I/O, never retaining application payloads or cryptographic keys) that captures domain online/pause transitions, service availability updates, SD peer reboots, subscription state changes, local direct grant/revoke events, TP reassembly failures, and TLS/DTLS reload or handshake diagnostics. Use `events` to reconstruct recent fault timelines even when file logging is disabled:

```sh
# Dump the latest 100 structured protocol events
bin/someipxctl --socket /tmp/someipxd.sock events --limit 100

# Filter security or service discovery events for a single domain
bin/someipxctl events --domain vehicle_ethernet --category security --limit 50
bin/someipxctl events --domain vehicle_ethernet --category sd --limit 50
```

The JSON response reports `recorded_total`, `overwritten_total` (entries evicted by wraparound), and an ascending `events` array where every record carries dual timestamps (`wall_unix_ms` and node-wide `mono_ms`).

---

## Status Snapshot Field Reference

The `status` snapshot reflects the daemon's current node state:

| Field Path (under `.value`) | Meaning and Diagnostic Focus |
| --- | --- |
| `alive` / `core_ready` | Whether the daemon and core loops are ready |
| `health.tasks` | Liveness status of network workers, SD workers, and event loops |
| `applications` | Number of connected local application sessions |
| `resources` | Total registered services, subscriptions, and fields |
| `pending_calls` | Number of in-flight method calls across the daemon |
| `connections.active[].datagram_retained_bytes` | Bytes currently held by a datagram receiver, including partial TP buffers, overhead, and unreleased payloads (`0` when released, `null` if unmeasured) |
| `connections.metrics` | Lifetime transport counters, notably `tp_timeouts` (reassembly timeouts), `tp_session_superseded` (same client/method overwritten by a newer Session ID), `tp_resource_rejections` (reassembly budget rejections), and `tp_invalid_segments` |
| `connections.recent_tp_failures` | Up to 64 recent TP reassembly failures (timestamp, connection ID, peer, service, method, Session ID, reason) |
| `capacity` | Capacity limits and current utilization across internal queues |
| `capacity.registrations_used` / `capacity.centralized_calls_bytes_used` | Current registered handle count and shared bytes for pending centralized calls and queued publications. Shards may also hold reusable lease space. |
| `objects.applications[].retained_field_bytes` | Current Field values including 128 B per value. This is part of `centralized_memory_bytes` for that application. A shared slice may keep an older value charged after replacement. |
| `diagnostics.domains` | Physical interface, IP, ports, and online/offline state per domain |
| `diagnostics.services` | Readiness, version, and owning applications of locally provided services |
| `diagnostics.remote_services` | Discovery and route binding state of remote dependencies |
| `diagnostics.runtime_lock` | Lifetime runtime shard-lock call, contention, wait-ns, and hold-ns totals plus per-shard breakdown (`shards`) |
