# Core Concepts: SOME/IP Communication Model

English | [简体中文](../../user/concepts.md)

[User Manual](README.md) · [Quick Start](quickstart.md) · [Application API](api.md)

Understanding the communication model and resource lifecycles before writing application code helps avoid common concurrency pitfalls and resource leaks.

---

## Architecture: Why a Centralized Daemon?

Automotive Ethernet communication demands strict resource isolation and predictable timing. In SOME/IP, Service Discovery (SD) timers, multicast listeners, UDP TP reassembly, and TLS/DTLS handshakes all require complex node-wide protocol state machines.

someipx uses a classic **resident daemon (`someipxd`) + application SDK** architecture:
- **Daemon (`someipxd`)**: The sole owner of node network protocol state. It binds ports, handles multicast traffic, drives SOME/IP-SD state machines, multiplexes UDP/TCP connections, and handles TP segmentation.
- **Application SDK**: Exposes a unified `Application` API for Rust, C, and C++17 developers. Applications talk to the daemon over high-performance local IPC without touching raw sockets or wire serialization.

This separation guarantees that if an application process crashes, the node network stack remains intact without leaking network ports or triggering SD announcement storms.

---

## Core Communication Entities

Service-oriented communication in SOME/IP revolves around the following entities:

```mermaid
flowchart LR
    Consumer["Consumer App"] -->|1. watch_service| Daemon["someipxd Daemon"]
    Provider["Provider App"] -->|2. offer_service| Daemon
    Daemon <-->|3. SOME/IP Network| Remote["Remote ECU"]
    Consumer -->|4. Interact via ServiceToken| Provider
```

### 1. Service and Instance
- **Service**: A logical group of application capabilities identified by a 16-bit Service ID (for example, body control or perception).
- **Instance**: A concrete deployment of a service identified by an Instance ID (for example, front-left vs. front-right radar).
- **Versioning**: Each service has a Major version (breaking changes) and a Minor version (backward-compatible changes). Consumers specify match rules to discover compatible instances.

### 2. Methods
Methods trigger explicit operations or data queries between applications:
- **Request-Response (RR)**: The client sends a request and waits (async or blocking) for the provider's reply. Even an empty payload is a valid application response.
- **Fire-and-Forget (FF)**: The client sends a request without expecting a reply (commonly used for high-frequency sensor sampling or logging). The SDK reports success once the request is accepted into the local send path.

### 3. Events and Eventgroups
- **Event**: Publish-subscribe push notifications emitted when the provider has new data.
- **Eventgroup**: SOME/IP requires events to be subscribed on the wire via Eventgroups. In someipx, applications subscribe directly by Event ID; the SDK and daemon automatically map events to their configured Eventgroups and perform wire negotiation.

### 4. Fields
A Field combines state storage with change notifications:
- **Getter**: Lets clients read the current field value on demand.
- **Setter**: Lets clients request a value update (the provider decides whether to accept or adjust it).
- **Notifier**: Broadcasts updates to subscribers whenever the value changes. Unlike plain events, **new subscribers immediately receive the current initial value upon subscription activation**.

---

## Provider Lifecycle and Readiness

### All-or-Nothing Readiness
In automotive systems, multiple local application processes often cooperate to implement one service instance (for example, Process A handles methods while Process B publishes sensor events).

someipx enforces strict **all-or-nothing readiness**:
1. Calling `app.offer_service()` registers only the local application's intent to provide its portion of the service.
2. The daemon aggregates all local registrations. **Only when every required capability in the service contract is present**—all methods have registered handlers, all fields have initial values, and network endpoints are bound—does the service become Available and begin broadcasting SOME/IP-SD Offers.
3. If any required capability disappears (for example, a process owning a required method exits unexpectedly), the daemon immediately marks the service unavailable and broadcasts StopOffer so external peers do not call a half-ready service.

### Suspending and Resuming
- Call `app.stop_offer_service()` to withdraw a service temporarily during mode changes or software updates.
- Field registrations and current values are retained in the SDK during suspension, so calling `offer_service()` later resumes without re-initializing field state.

---

## Consumer Lifecycle and Service Tokens

### Asynchronous Discovery and `ServiceToken`
To prevent races in distributed calls, someipx uses `ServiceToken`:

1. **Continuous discovery (`watch_service`)**: Applications register watches during startup and continue initializing without blocking for providers.
2. **Receiving a token (`Available`)**: When a matching service becomes available, the SDK invokes the `Available(ServiceToken)` callback with an unforgeable access token.
3. **Using the token**: Subsequent `subscribe`, `call`, and `post` operations require an active `ServiceToken`.
4. **Service unavailability and token invalidation**: If the peer becomes unavailable (TTL expiry or StopOffer), the token is immediately invalidated so late responses or in-flight calls cannot corrupt application state. When the peer becomes available again, a new `ServiceToken` is issued.

---

## Resource Management and Explicit Teardown

Clear lifecycle boundaries prevent resource leaks in long-running systems:

- **`app.cancel(request_id)`**: Cancels a single in-flight async call without affecting other calls or subscriptions.
- **`app.unsubscribe(token, event_id)`**: Unsubscribes from an event. When multiple local applications share one network Eventgroup, the daemon sends StopSubscribe on the wire only after the last local subscriber leaves.
- **`app.stop_watch_service(&watch_handle)`**: Stops continuous discovery and cleans up associated subscriptions and pending operations.
- **`app.stop_offer_service(service)`**: Withdraws the offered service.
- **`app.shutdown().await` / `sx_app_deinit()`**: Gracefully closes local IPC and releases all session resources on exit.

---

## Callback Dispatch and Threading Model

To guarantee deterministic latency and high throughput, the SDK decouples I/O and callback lanes:

- **Network I/O & protocol state**: Runs on dedicated async event loops, never blocking application threads.
- **Isolated callback lanes**: Incoming work is separated by role:
  - **Application lane**: Method request handlers, field setters, and event notifications;
  - **Control lane**: Service discovery updates and subscription ACK/NACK notices;
  - **Result lane**: Async call completion callbacks;
  - **Diagnostic lane**: Disconnect and data-loss alerts.

This isolation ensures that **even under heavy event bursts, critical discovery notifications and method call results continue to be delivered promptly** without starvation.

> [!IMPORTANT] Best Practice
> Keep callbacks lightweight. If a method needs slow disk I/O or heavy computation, hand the work off to your own worker pool and reply asynchronously using deferred responses (such as Rust's `ResponseSender`) instead of blocking SDK callback threads.

When embedded beneath an upper framework (such as AUTOSAR AP `ara::sm` / `ara::exec` / `ara::log`), `someipx` exposes thin integration hooks without absorbing upper-platform state machines: per-domain `someipxctl domain pause/resume` (isolating sibling domains), atomic certificate/CRL reload via `SIGHUP` or `someipxctl security reload`, thread-start hooks for scheduling/affinity, and an external log callback for upper-layer log routing.
