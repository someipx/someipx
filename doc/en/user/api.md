# Application API Reference (Rust, C, and C++)

English | [简体中文](../../user/api.md)

[User Manual](README.md) · [Quick Start](quickstart.md) · [Core Concepts](concepts.md) · [Configuration Reference](configuration.md)

someipx provides a consistent `Application` communication entry point for applications:
- **Rust SDK**: The `someipx_sdk` crate, offering `async/await` APIs and matching blocking wrappers (`_blocking`);
- **C / C++ SDK**: The `someipx_sdk_c` library with a C99 header (`include/someipx.h`) and a zero-dependency header-only C++17 RAII wrapper (`include/someipx.hpp`, `-fno-exceptions` compatible).

Applications invoke high-level APIs for service discovery, method calls, events, and fields while the SDK and daemon manage IPC framing, protocol state machines, and event loops.

---

## Core API Concepts

### 1. Service Identity (`ServiceId`) and Discovery Filter (`ServiceMatch`)
Every service instance is uniquely identified by a 4-tuple:
- `service_id` (`u16`): Service identifier
- `instance_id` (`u16`): Instance identifier
- `major` (`u8`): Major version (incremented on breaking changes)
- `minor` (`u32`): Minor version (incremented on backward-compatible changes)

```rust
pub struct ServiceId {
    pub service_id: u16,
    pub instance_id: u16,
    pub major: u8,
    pub minor: u32,
}

pub struct ServiceMatch {
    pub service_id: u16,
    pub instance: Instance,        // Exact(u16) | Any
    pub major: u8,
    pub minor: MinorMatch,         // Exact(u32) | Any | AtLeast(u32)
    pub domain: Option<DomainId>,  // Explicit domain, or None when unambiguous in config
}
```

Discovery supports wildcard matching. Providers advertise their concrete `minor` in Offers; consumers configure a minimum compatible version and advertised `minor` must be greater than or equal to that floor.

### 2. Errors and Return Codes

SOME/IP distinguishes two layers of outcomes, kept strictly separate in the SDK:
1. **SDK local errors (`ErrorCode`)**: Local failures such as invalid config, disconnect, resource exhaustion, or call timeout;
2. **Wire return codes (`ReturnCode`)**: Protocol/application status returned by the remote peer (e.g., `Ok`, `NotReady`, or application-defined codes).

```rust
#[non_exhaustive]
pub enum ReturnCode {
    Ok, NotOk, UnknownService, UnknownMethod, NotReady, NotReachable,
    Timeout, WrongProtocolVersion, WrongInterfaceVersion, MalformedMessage,
    WrongMessageType, E2eRepeated, E2eWrongSequence, E2e, E2eNotAvailable, E2eNoNewData,
    Reserved(u8),
}
```

Two response kinds are supported:
- **Normal response (`Response`)**: `MethodResponse::response(code, payload)` can carry a normal response payload even with a non-zero application return code (such as `NotOk`);
- **Extended error (`Error`)**: `MethodResponse::error(code, error_details)` carries contract-defined error detail payloads.

### 3. Reading E2E-Protected Data

Before interpreting application payload bytes, inspect `e2e`. Rust requests, event notifications, method result callbacks, `call().await` responses, and timeout errors (`Error.e2e`) all expose this field (`None` when E2E is disabled). When enabled, `profile` holds the per-frame check outcome and `state` holds the optional reception state-machine status; both are independent of the SOME/IP return code. The application payload has the protection header stripped and can be passed directly to your decoder. Protection and verification execute inside the application SDK for remote, centralized local, and local direct paths alike—IPC and direct `socketpair` frames always carry authentic protected payloads.

```rust
let reply = app.call(&token, method_id, payload, timeout).await?;
if let Some(check) = reply.e2e {
    if !check.profile.accepted() || check.state == Some(SmState::Invalid) {
        eprintln!("discarding reply: {:?}", check);
        return Ok(());
    }
}
// Interpret reply.payload according to reply.return_code and reply.kind.
```

`OkSomeLost` indicates the current frame passed checks after intervening frames were lost; stricter applications may accept `Ok` only. On timeout, method callbacks still receive local `Timeout` while E2E-configured calls also report `NoNewData`; cancellation never fabricates a check sample. The SDK never guesses event publish periods in the absence of events.

In C99 callbacks, inspect `request->e2e`, `result->e2e`, or `event->e2e`. `profile == SX_E2E_UNPROTECTED` means unchecked and `state == SX_SM_DISABLED` means no state-machine status; do not treat these enum values as bitmasks. See [E2E Configuration](configuration.md#enabling-end-to-end-protection-for-members).

### 4. Callbacks and Threading Model

On connect, the SDK creates 3 thread pools by default (5–7 threads total) and lazily creates a 2-thread subscription pool on first event subscription (7–9 threads total). Each logical lane maintains independent item and byte budgets so high-rate application traffic cannot starve control notices:
- **I/O pool (1 thread by default)**: Runs a single-threaded Tokio event loop driving IPC, direct channels, and timers;
- **Application callback pool (2–4 threads based on CPU count)**: Dispatches method requests, Field setters, and event notifications;
- **Control callback pool (2 threads)**: Shared across service discovery (Available/Unavailable), explicit call result callbacks, and diagnostic alerts (disconnect/data loss);
- **Subscription callback pool (2 threads, created on first subscribe)**: Executes subscription status callbacks separately from discovery, results, and application traffic; retained until shutdown (retries are safe if creation fails).

> [!IMPORTANT] Callback Rules
> Invocations of the same callback handler are strictly serialized; different handlers may run concurrently. **Never block synchronously inside a callback waiting for another callback**, and avoid long blocking compute. Offload heavy work to your own worker threads.

---

## Rust API

### Complete Consumer Example
<a id="complete-consumer-example"></a>

First start the daemon and provider from the [Quick Start](quickstart.md). Save the code below as `src/main.rs` in your Rust project (see [Rust integration](README.md#integrating-into-your-rust-project)). Pass the socket path and config path as CLI arguments; omitted arguments default to the package-root example paths.

```rust
use someipx_sdk::{
    Application, Config, Instance, MethodResult, MinorMatch,
    RequestOutcome, ServiceAvailability, ServiceMatch,
};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let socket = std::env::args().nth(1).unwrap_or_else(|| "/tmp/someipxd.sock".into());
    let config = std::env::args().nth(2).unwrap_or_else(|| "examples/sdk-example.toml".into());
    let app = Application::connect_blocking(socket, "rust-doc-client", Config::from_file(config)?)?;
    let client = app.clone();
    let watch = app.watch_service(ServiceMatch {
        service_id: 0x1234,
        instance: Instance::Exact(1),
        major: 1,
        minor: MinorMatch::Any,
        domain: None,
    }, move |status| {
        if let ServiceAvailability::Available(token) = status {
            let submitted = client.call_with(&token, 1, b"hello".to_vec().into(),
                Duration::from_secs(2), 0, Some(|result: MethodResult| {
                    match result.outcome {
                        RequestOutcome::Response(response) => println!("echo: {:?}", response.payload),
                        RequestOutcome::Sent => println!("sent"),
                        RequestOutcome::Failed(error) => eprintln!("call failed: {error}"),
                    }
                }));
            if let Err(error) = submitted {
                eprintln!("submit failed: {error}");
            }
        }
    })?;
    println!("press Enter to stop");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    app.stop_watch_service(&watch)?;
    app.shutdown_blocking()?;
    Ok(())
}
```

This program registers continuous discovery and continues immediately, submitting the echo request once the service is available. Callbacks run on SDK threads—no application Tokio runtime is required. For `async/await`, use `Application::connect(...).await`, `call(...).await`, and `shutdown().await`.

If `shutdown_blocking()` times out, it returns `ErrorCode::Timeout` while the already-started shutdown task continues in the background; repeated calls do not restart shutdown.

### Core Provider APIs

#### Registering and Unregistering Method Handlers
```rust
// Register a single method, or use Method::Any as a catch-all fallback
app.register_request_handler(service, Method::Exact(method_id), handler)?;
app.register_request_handler(service, Method::Any, fallback_handler)?;

// Unregister a handler
app.unregister_request_handler(service, selector)?;
```

#### Deferred Responses
When a method needs async I/O or heavy work, call `request.defer()` to transfer reply ownership to your own background thread without occupying an SDK callback thread. If spawning onto a Tokio runtime, capture and pass your runtime `Handle` explicitly rather than assuming SDK callback threads run inside Tokio:

```rust
app.register_request_handler(service, Method::Exact(2), |req| {
    match req.defer() {
        Ok(mut sender) => {
            std::thread::spawn(move || {
                let result_data = do_heavy_computation(); // application sync work
                if let Err(error) = sender.respond_blocking(
                    MethodResponse::response(ReturnCode::Ok, result_data)
                ) {
                    eprintln!("reply failed: {error}");
                }
            });
        }
        Err(error) => eprintln!("cannot defer: {error}"),
    }
})?;
```

#### Publishing Events

`app.publish_event(service, event, payload)?` returns a publish operation. Submission reserves result capacity up front and occupies send queue capacity only when queueing is needed. If submission immediately returns `ResourceExhausted`, nothing was delivered. Once a publish operation handle is returned, a later error while awaiting completion means some subscribers may already have received the event (see [local direct delivery notes](runtime.md#local-direct-transport-for-methods-and-events)).

#### Field Registration and Publishing
```rust
use someipx_sdk::{FieldAccessors, Setter};

// Register a Field with an initial value and Setter callback
app.register_field(
    service,
    FieldAccessors { getter: Some(10), setter: Some(11), notifier: Some(0x8010) },
    Some(vec![1, 2, 3].into()), // initial value
    Some(Setter::new(|req| {
        // On success, the cached Field value updates and notifies subscribers
        MethodResponse::response(ReturnCode::Ok, req.payload)
    })),
)?;

// Proactively update the Field and broadcast to subscribers
let publish = app.publish_field(service, accessors, new_value)?;
publish.await?; // wait for local write completion
```

### Core Consumer APIs

#### Continuous Discovery (`watch_service`)
```rust
let watch = app.watch_service(query, |status| match status {
    ServiceAvailability::Available(token) => {
        // Service is available; use ServiceToken to subscribe or invoke methods
    }
    ServiceAvailability::Unavailable(service) => {
        // Service became unavailable; previous token is now invalid
    }
    ServiceAvailability::Failed(err) => {
        // Discovery error
    }
})?;

// Stop watching
app.stop_watch_service(&watch)?;
```

#### Method Calls (RR and FF)
```rust
// 1. Request-Response
let resp: ReceivedResponse = app.call(&token, method_id, payload, Duration::from_secs(3)).await?;

// 2. Fire-and-Forget
app.post(&token, ff_method_id, payload, Duration::from_secs(3)).await?;

// 3. Callback-based call (returns RequestId for tracking or cancellation)
let req_id = app.call_with(&token, method_id, payload, timeout, context, Some(|result| {
    match result.outcome {
        RequestOutcome::Response(resp) => println!("ok: {:?}", resp.payload),
        RequestOutcome::Failed(err) => eprintln!("failed: {err}"),
        RequestOutcome::Sent => println!("FF sent"),
    }
}))?;

// Cancel an in-flight request
app.cancel(req_id)?;
```

#### Event Subscriptions
```rust
let sub = app.subscribe(&token, event_id,
    |notification| {
        println!("event {}: {:?}", notification.event, notification.payload.as_slice());
    },
    |status| {
        println!("subscription status: {:?}", status);
    },
)?;

// Optional: wait until subscription becomes Active on the wire
sub.wait_active(Duration::from_secs(2)).await?;

// Unsubscribe
app.unsubscribe(&token, event_id)?;
```

#### Inspecting Active Method and Event Routes (`method_path` / `event_path`)
```rust
let method_status = app.method_path(&token, method_id);
let event_status = app.event_path(&token, event_id);
// `route` is Centralized, DirectOnline, or Unavailable;
// when Unavailable, `reason` distinguishes InvalidMethod, InvalidEvent, NotSubscribed,
// SubscriptionInactive, ControlOffline, ControlReconciling, TokenReleased, etc.
```

For single-provider local services, ordinary methods and active event subscriptions report `DirectOnline` once their `socketpair` grant is attached; Field notifiers, collaborative services, and remote services report `Centralized`. Calling `unsubscribe` detaches local direct event grants immediately so `event_path` reports `Unavailable` (`UnavailableReason::NotSubscribed`).

---

## C API

The C99 header is at `include/someipx.h`. Every C function returns an `int32_t` status code (`SX_OK` / `0` on success, negative error code on failure).

### Status Code Reference

| Macro | Value | Meaning / Typical Cause |
| --- | --- | --- |
| `SX_OK` | 0 | Operation succeeded |
| `SX_INVALID_ARGUMENT` | -1 | Null pointer, invalid format, or out-of-range value |
| `SX_INTERNAL` | -2 | Internal error |
| `SX_UNSUPPORTED` | -3 | Feature unsupported on this platform/environment |
| `SX_CALLBACK_FORBIDDEN` | -4 | Blocking wait disallowed inside an SDK callback thread (prevents deadlock) |
| `SX_INVALID_CONFIG` | -5 | Invalid or conflicting configuration |
| `SX_CONFLICT` | -6 | Conflicting registration (e.g., duplicate method handler) |
| `SX_NOT_OWNER` | -7 | Caller does not own the resource or handle mismatch |
| `SX_STALE_HANDLE` | -8 | Handle invalidated (service restart or session changed) |
| `SX_ALREADY_RELEASED` | -9 | Resource already released |
| `SX_UNAVAILABLE` | -10 | Service unavailable or underlying endpoint not ready |
| `SX_TIMEOUT` | -11 | Operation timed out |
| `SX_CANCELLED` | -12 | Operation cancelled |
| `SX_DISCONNECTED` | -13 | Control connection to daemon lost |
| `SX_RESOURCE_EXHAUSTED` | -14 | Local queue full or resource budget exhausted |
| `SX_INVALID_MESSAGE` | -15 | Message validation failed |
| `SX_TRANSPORT` | -16 | Underlying socket send/receive error |

### Complete C Example
<a id="complete-c-example"></a>

Save the code below as `my_app.c` at the package root and compile it per the [C/C++ integration steps](README.md#integrating-into-a-cc-project). Start the daemon and provider from the Quick Start first, then run `/tmp/my-app /tmp/someipxd.sock /tmp/someipx-example.toml` from the package root.

```c
#include "someipx.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void on_result(void *user, const sx_app_result *result) {
    (void)user;
    if (result->kind == SX_RESULT_RESPONSE) {
        printf("echo: %.*s\n", (int)result->len, (const char *)result->data);
    } else if (result->kind == SX_RESULT_FAILED) {
        fprintf(stderr, "call failed: %d\n", result->error);
    }
    fflush(stdout);
}

static void on_service(void *user, const sx_service_availability *status) {
    if (status->kind == SX_SERVICE_AVAILABLE) {
        const uint8_t message[] = "hello from C";
        uint64_t request = 0;
        int32_t rc = sx_app_call_with(user, status->token, 1, message,
            sizeof(message) - 1, 2000, 0, on_result, NULL, &request);
        if (rc != SX_OK) fprintf(stderr, "submit failed: %d\n", rc);
    }
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s SOCKET CONFIG\n", argv[0]);
        return 2;
    }
    FILE *file = fopen(argv[2], "rb");
    if (!file) { perror("open config"); return 1; }
    if (fseek(file, 0, SEEK_END) != 0) { fclose(file); return 1; }
    long size = ftell(file);
    if (size < 0 || fseek(file, 0, SEEK_SET) != 0) { fclose(file); return 1; }
    uint8_t *config = malloc((size_t)size + 1);
    if (!config) { fclose(file); return 1; }
    size_t read = fread(config, 1, (size_t)size, file);
    int failed = ferror(file);
    fclose(file);
    if (failed || read != (size_t)size) { free(config); return 1; }
    const uint8_t name[] = "c-doc-client";
    sx_app *app = NULL;
    int32_t rc = sx_app_connect((const uint8_t *)argv[1], strlen(argv[1]),
        name, sizeof(name) - 1, config, read, &app);
    free(config);
    if (rc != SX_OK) { fprintf(stderr, "connect failed: %d\n", rc); return 1; }
    sx_service_match query = {
        .service_id = 0x1234, .instance_id = 1, .major = 1,
        .instance_is_any = SX_INSTANCE_EXACT, .minor_match = SX_MINOR_ANY,
        .minor = 0, .domain = NULL, .domain_len = 0,
    };
    sx_watch_id watch = 0;
    rc = sx_app_watch_service(app, query, on_service, app, &watch);
    if (rc == SX_OK) {
        puts("press Enter to stop");
        getchar();
        rc = sx_app_stop_watch_service(app, watch);
    }
    int32_t closed = sx_app_deinit(app);
    if (rc != SX_OK || closed != SX_OK) {
        fprintf(stderr, "watch/close failed: %d/%d\n", rc, closed);
        return 1;
    }
    return 0;
}
```

### Lifecycle and Callback Safety Rules

1. **Borrowed pointers and token ownership**: `payload`, `context`, and `token` passed into a callback are valid only for the duration of that callback. To retain `token` across threads or after the callback returns, call `sx_app_retain_service_token` to obtain an independently owned handle. Each owned handle must be released once without racing against concurrent calls; if multiple threads accidentally call `sx_app_release_service` concurrently, only one executes the release while others receive `SX_INVALID_ARGUMENT`, and in-flight calls never touch freed memory. If daemon revocation fails, the token stays in the table so release can be retried.
2. **Safe shutdown (`sx_app_deinit`)**: `sx_app_deinit(app)` waits for all running and pending callbacks to drain up to `sdk.control_timeout_ms`. Once callback pools have stopped during shutdown, late completion notices are dropped without invoking C callbacks and without hanging `sx_app_deinit`. If a stuck application callback causes `SX_TIMEOUT`, `app` remains valid so you can unblock the callback and retry cleanup safely.
3. **No blocking re-entry (`SX_CALLBACK_FORBIDDEN`)**: Inside any SDK callback call stack, blocking APIs such as `sx_app_deinit`, `sx_app_resolve_service`, and `sx_app_subscribe_wait_active` are forbidden and return `SX_CALLBACK_FORBIDDEN` to prevent deadlocks.
4. **Per-instance input staging budget**: Submitting requests, replies, deferred replies, events, or field updates copies caller bytes into an internal staging buffer before returning. Each `sx_app` instance owns an isolated 8 MiB budget so multiple instances in one process never starve one another; exceeding the budget returns `SX_RESOURCE_EXHAUSTED` until in-flight buffers drain.
5. **Inspecting method and subscribed-event routes (`sx_app_method_path` / `sx_app_event_path`)**: Pass a live `sx_app *`, `sx_service_token *`, and method/event ID to populate `sx_method_path_status` or `sx_event_path_status` (`sx_event_route`), reporting `SX_ROUTE_CENTRALIZED`, `SX_ROUTE_DIRECT_ONLINE`, or `SX_ROUTE_UNAVAILABLE` alongside `sx_unavailable_reason` (including `SX_UNAVAILABLE_INVALID_EVENT`, `SX_UNAVAILABLE_NOT_SUBSCRIBED`, and `SX_UNAVAILABLE_SUBSCRIPTION_INACTIVE`). Both queries are non-blocking and callback-safe.

### Embedding Hooks (Rust and C)

Upper frameworks (such as AUTOSAR AP `ara::exec` / `ara::log`) can register process-level hooks before connecting:
- **Thread-start hook**: Use `Config::with_thread_start_hook` in Rust (`someipx_runtime::set_thread_start_hook` is also available when embedding the daemon directly from the source workspace; that crate is not bundled in the prebuilt binary SDK archive) or `sx_set_thread_start_hook(handler, user)` in C. Invoked once on each spawned worker thread (`io`/`ctl`/`biz`/`sub`) with role, index, and name; combine with `[sdk]` worker counts or 4-argument `Config::with_worker_counts(io, control, business, subscription)` to run lightweight single-thread-per-pool deployments.
- **Unified pluggable logging APIs**: Default output goes directly to `stderr` (zero local files or background sink threads; respects `SOMEIPX_LOG` and `SOMEIPX_LOG_RATE_LIMIT`). Rust exposes `set_log_handler`, `clear_log_handler`, `use_rust_log_facade`, `set_log_file`, `set_log_level`, `set_log_filter`, and `set_log_rate_limit`; C exposes `sx_set_log_handler` (`NULL` restores default `stderr`), `sx_set_log_file`, `sx_set_log_level`, `sx_set_log_filter`, and `sx_set_log_rate_limit`. Callback records include `wall_unix_ms`, node-wide `mono_ms`, `pid`, OS `tid`, and sanitized bounded text, with pre-format level/target filtering.
- **Authorization policy and embedded daemon integration (source workspace only)**: When embedding the daemon in-process from the full source workspace, Rust integrators can use `someipx_daemon::DaemonBuilder` (not bundled in the prebuilt binary SDK archive) to configure sockets, configs, worker count, `AdminPolicy`, a custom `Authorizer`, and `on_ready`, returning a `DaemonHandle` for graceful shutdown with built-in Unix `NOTIFY_SOCKET` (`sd_notify` `READY=1` / `STOPPING=1`) support. When an `Authorizer` is installed, both `authorize` and fail-closed `authorize_direct` receive kernel `PeerIdentity`.

## C++17 RAII Wrapper (`include/someipx.hpp`)

`include/someipx.hpp` provides a zero-dependency header-only C++17 wrapper over the C99 ABI designed for automotive `-fno-exceptions` builds (returning `int32_t` status codes via `someipx::Result<T>` without throwing):
- **Deterministic RAII ownership**: `someipx::Application`, `ServiceToken` (with explicit `retain()` for cross-thread sharing), `WatchGuard`, `SubscriptionGuard`, and `DeferredResponse` are move-only guards that automatically unsubscribe, stop watching, release tokens, or drain/close cleanly on destruction;
- **Safe callback lifetime**: Heap-stable callback contexts manage both persistent and one-shot `std::function` handlers, reclaiming unexecuted one-shot contexts only after `Application::deinit()` drains all SDK callback pools;
- **Full feature parity**: Supports sync/deferred RR, FF, `SX_ERROR` extended errors, event pub/sub, Field getter/setter/notifier, symmetric `ServiceToken::method_path(uint16_t)` / `ServiceToken::event_path(uint16_t)` route inspection, and `someipx::hooks` for logging and thread-start hooks. See `examples/cpp_application.cpp` and [C/C++ integration](README.md#integrating-into-a-cc-project).

## Generating Rust, C99, and C++17 Codecs from One `.sidl` Schema
<a id="generating-rust-c99-and-cpp17-codecs-from-one-sidl-schema"></a>

When Rust, C99, and C++17 applications communicate, share a single [schema file](../../../examples/idl/vehicle.sidl) and bind it to the same [serialization profile](../../../examples/idl/profiles.toml) (with optional [exception overrides](../../../examples/idl/vehicle.override.toml) for rare field bounds or bitfields). `.sidl` defines field order, types, `optional` flags, and TLV tags; `profiles.toml` defines endianness, alignment, string encoding, and length-field widths independently of daemon network config. `someipx-gen` emits pure data structures and wire serializers/deserializers only—never `ara::com`-style Proxy/Skeleton service stubs.

Run the prebuilt generator from the SDK package root. Most projects only pass `--schema`, `--profiles`, and `--profile`; if one C binary integrates multiple services with different profiles, pass `--c-prefix` to namespace generated C symbols; for C++17 headers, pass `--cpp-namespace <ns>` (`a::b` nested namespaces or `""` for the global namespace; defaults to a sanitized lowercase identifier derived from the output filename stem, such as `vehicle` for `vehicle.hpp`):

```sh
bin/someipx-gen \
  --schema examples/idl/vehicle.sidl \
  --profiles examples/idl/profiles.toml --profile config2 \
  --override examples/idl/vehicle.override.toml \
  --rust generated/vehicle.rs --c-header generated/vehicle.h --c-source generated/vehicle.c \
  --cpp-header generated/vehicle.hpp
```

Pass only the output flags needed by your target project:
- **Rust**: Depend on `someipx-wire` and call `status.encode()?` / `VehicleStatus::decode(&payload)?`.
- **C99**: Compile and link the generated `.c`, include the `.h`, pass a fresh output struct to `vehicle_status_decode`, and release dynamic strings/arrays with `vehicle_status_free` on success (see the [complete C typed codec example](../../../examples/c_typed_codec.c)).
- **C++17 (`--cpp-header`)**: Emits a zero-dependency header-only RAII codec using standard C++17 headers only, compatible with `-std=c++17 -fno-exceptions -fno-rtti`. Fields use RAII containers (`std::vector`, `std::string` with UTF-8/UTF-16 helpers, `std::optional`, `std::array`, and index-addressed `std::variant`) with no manual free calls, exposing non-throwing `encode()` (`someipx::codec::EncodeVecResult`), fixed-buffer `encode_into(buf, cap)` (`EncodeResult`, supporting dry-run sizing with `nullptr, 0`), and `Type::decode(buf, len)` (`DecodeResult<Type>` / `CodecError`). See the [complete C++17 typed codec example](../../../examples/cpp_typed_codec.cpp) pairing `include/someipx.hpp` with generated C++17 types.

- Scalars follow the profile's `byte_order` (`"big"` or `"little"`, default big-endian). Length prefixes, TLV tags, and union selectors are always big-endian (network byte order); lengths count bytes, not elements. By default `struct_length_field_bytes = 0` and `fixed_array_length_field_bytes = 0`, while strings, dynamic arrays, and unions default to 4-byte length prefixes. Lengthless unions accept only fixed-size, equal-length variants.
- Use `--override` only for exceptions such as `min_elements`/`max_elements` on dynamic arrays or `alignment_bytes` (`1`, `2`, `4`, `8`, `16`, or `32`) after variable-length strings/arrays. Alignment offsets are measured from the start of the SOME/IP payload, with no trailing padding after the final member.
- Strings default to UTF-8 with BOM and null terminator; `encoding` also supports `utf16be` and `utf16le`. `string<N>` denotes a fixed `N`-byte field (including BOM and terminator); encoding keeps whole characters that fit and zero-pads the rest. Disable BOM or null termination explicitly via `string_bom = false` or `string_null_terminated = false` if required by the peer.
- To enable TLV encoding (for forward evolution or `optional` fields), prefix every struct field in `.sidl` with a 12-bit tag (`1: uint16 error_code; 2: optional string ecu_name;`). TLV structs always require a non-zero outer length field (defaulting to 4 bytes if `struct_length_field_bytes = 0`). Unknown tags are skipped; duplicate known tags or missing required fields return an error. Nested variable-length members inherit the outermost TLV length width.
- Bitfields are configured under `[types.<TypeName>.bitfield]` in `--override` with a `carrier` (`uint8`/`uint16`/`uint32`/`uint64`) and per-field `offset` and `width` (e.g., `mode = { offset = 3, width = 3 }` uses bits 3–5 for values 0–7). Bit 0 is always the least significant bit; endianness affects only the carrier integer on the wire. Invalid, overlapping, or out-of-range widths fail generation; out-of-range runtime values fail encoding.
