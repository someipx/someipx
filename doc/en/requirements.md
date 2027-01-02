# someipx Product Requirements

English | [简体中文](../requirements.md)

This document defines the product behaviors expected of someipx as a SOME/IP communication SDK and serves as the baseline for design and implementation. It contains 64 requirements (`PR-001` through `PR-065`, with `PR-017` unused), each specifying behavioral requirements and acceptance criteria; `Q01` through `Q05` are the quantitative targets in Section 3. Current status and remaining work are tracked in [progress.md](progress.md), and AUTOSAR standards conformance and intentional deviations are recorded in [standards.md](standards.md).

## 1. Product Goals

someipx is a SOME/IP communication SDK for application developers and system integrators, comprising a resident communication daemon (`someipxd`) and application API libraries. Applications attach via the SDK to perform service offering/discovery, event publish/subscribe, method invocation/handling, and field access/updates.

The product delivers as a reusable SDK supporting multi-application collaboration, independent configuration, explicit communication states and errors, standards-based recovery, bounded resource consumption, and actionable diagnostics.

Requirement IDs (`PR-xxx`) provide stable references across design, implementation, and progress tracking and do not imply priority or build order. Target timing bounds for network interface unavailability are noted in Section 5.

### 1.1 Users and Key Scenarios

| User | Key Tasks Enabled by the Product |
| --- | --- |
| Service Provider App | Offer or withdraw services, publish events, handle Methods and Fields |
| Service Consumer App | Discover services, receive events, issue calls, and inspect outcomes |
| System Integrator | Compose configs, assign endpoints, deploy and qualify on target nodes |
| Tester & Diagnostician | Inspect state, diagnose faults, reproduce failures, and verify recovery |
| External SOME/IP Peer | Exchange standard SOME/IP traffic over agreed service contracts |

Key scenarios include multiple independent applications running concurrently, multiple local applications cooperatively providing a single service instance presented externally as one provider, fan-out to multiple event subscribers, service/network state transitions, peer reboots, slow consumers, mixed large and small messages, and independent-peer interoperability.

### 1.2 External Protocol Target

Network behavior shall conform to AUTOSAR Foundation R24-11 [SOME/IP](https://www.autosar.org/fileadmin/standards/R24-11/FO/AUTOSAR_FO_PRS_SOMEIPProtocol.pdf) and [SOME/IP-SD](https://www.autosar.org/fileadmin/standards/R24-11/FO/AUTOSAR_FO_PRS_SOMEIPServiceDiscoveryProtocol.pdf) for applicable roles, transports, and capabilities. For TC8 interoperability, domains default to replying via multicast to valid Finds with Unicast Flag `0` and interpreting non-SD return codes using the low 6 bits; each domain may explicitly switch to strict R24-11 mode (ignoring such Finds and interpreting full-byte return codes) without relaxing any other wire checks.

### 1.3 Capability Scope and Phases

- **Phase 1**: Byte-stream application payload SOME/IP communication covering SD, Events, Methods, Fields, TCP/UDP, multicast, TP segmentation/reassembly, configuration, and lifecycle management; applications define payload semantics while someipx delivers payload bytes faithfully.
- **Phase 2**: Full SOME/IP standard data types and serialization/deserialization, OPEN Alliance TC8 v3.0 SOME/IP conformance testing, and `PR-001` multi-platform target support and deployment qualification.
- **Security & Extensibility**: TLS and DTLS secure transport plus extension hooks for external IAM authentication and authorization.

### 1.4 Application-Observable States

- **Discovery Available**: Valid service information matching the query exists.
- **Transport Ready**: Required transport links are ready to send and receive.
- **Subscription Active**: Dynamic subscription is acknowledged, or static subscription is active per config.
- **Data Received**: Concrete payload data arrived at the application.
- **Operation Complete**: The operation reached its local or remote completion condition or returned an explicit error.

The product reports these states distinctly and lets applications correlate state changes and outcomes with specific services and requests.

### 1.5 Product Positioning and Scope Boundaries

someipx is a **pure SOME/IP communication protocol stack and foundational SDK**. In series-production automotive ECU software architectures it can be used standalone or embedded as the SOME/IP communication binding beneath an upper-layer framework (such as `ara::com` in an AUTOSAR Adaptive Platform); it is **not** a full AUTOSAR AP framework.

Accordingly, product responsibilities are bounded as follows:

- **In scope for someipx**: standard SOME/IP and SOME/IP-SD protocol behavior, transport multiplexing and transparent SOME/IP-TP segmentation/reassembly, transport security (TLS/DTLS), application-side E2E protection (covering Ordinary Profiles that depend on SOME/IP header fields as well as Method Profiles), local IPC and local direct transport, strict deployment configuration, socket QoS markings, a stable C99 ABI with a thin zero-dependency C++17 RAII header wrapper, lightweight standard-type wire-codec generation (`someipx-gen` for Rust, C99, and C++17 headers), and thin integration hooks required by an enclosing platform (such as pluggable authorization, logging, thread initialization, and domain-level communication control).
- **Explicitly out of scope for someipx (owned by the enclosing platform or sibling components)**:
  - **ARXML parsing and toolchain conversion**: vehicle communication-matrix ARXML ingestion and artifact generation belong to the upper platform toolchain, which emits someipx deployment configs; `someipx-gen` remains a lightweight wire-codec generator rather than a full ARXML/IDL ecosystem.
  - **Upper-layer framework language stubs (such as C++14/17 `ara::com` Proxy/Skeleton codegen)**: generated and owned by the upper communication framework; someipx provides the underlying byte-stream SDK, stable C99 ABI, thin zero-dependency C++17 RAII header over the C99 ABI, and lightweight standard-type wire codecs rather than `ara::com` Proxy/Skeleton codegen.
  - **Same-node high-bandwidth shared-memory (SHM) zero-copy data planes**: camera frames, point clouds, and similar high-throughput local zero-copy streams belong to a dedicated IPC/SHM binding in the upper framework rather than the SOME/IP stack.
  - **Vehicle Network Management (AUTOSAR NM) state machines, IAM Policy Decision Points (PDPs), Platform Health Management (PHM), and process-wide OS policies**: owned by the enclosing platform's functional clusters; someipx exposes thin hooks where needed, does not embed parallel platform state machines, and does not unilaterally apply process-global policies such as `mlockall` inside the application SDK.

## 2. Functional Requirements

### 2.1 Runtime Environment and Application Attachment

#### PR-001 Phase 2 Target Platform Support

**Requirement**: Support Linux, QNX, Android Automotive (`target_os = "android"`), macOS on Apple silicon, and Windows, including resource-constrained `aarch64` embedded OS targets with consistent core communication behavior.

**Acceptance**: Complete installation, application attach, service communication, network up/down, and shutdown tests on each target OS and `aarch64` embedded target, recording CPU, memory, and resource usage.

#### PR-002 Independent Application Attachment

**Requirement**: Multiple applications shall attach independently to offer and consume SOME/IP services via SDK APIs with explicit operation outcomes.

**Acceptance**: Run at least two independent applications concurrently across all operation types; attaching, stopping, or crashing one must leave other applications unaffected.

#### PR-003 SDK Delivery and User Documentation

**Requirement**: Deliver a runnable daemon, Rust and C99 API libraries, a thin zero-dependency C++17 RAII header over the C99 ABI, build-system integration descriptors, installation/configuration/API guides, runnable examples, and error references enabling developers to build standalone SOME/IP applications.

**Acceptance**: Deploy and start the daemon from documentation, build and run standalone Rust, C99, and C++17 applications exercising Services, Events, Methods, and Fields across normal and key error paths.

### 2.2 Configuration and Deployment

#### PR-004 Independent Configuration Composition

**Requirement**: Support composing multiple independent config files so new applications and services integrate by adding their own files. Both provider and consumer declarations specify domain, service ID, instance ID, and version; consumer declarations reject provider-only offer timing and sending policies. Merging and conflict rules must be deterministic.

**Acceptance**: Reordering input files yields identical results; adding conflict-free configs preserves existing effective configs; conflicts identify both conflicting sources.

#### PR-005 Configuration Validation

**Requirement**: Validate service IDs, instances, versions, eventgroups, transports, endpoints, and timing constraints before activation. All UDP/DTLS members enable TP internally without user-facing payload-limit, MTU, TP-toggle, or security-overhead fields. Derive service eventgroups from events and Field notifiers when omitted; allow Field declarations by member IDs alone. Errors identify conflicting object, location, and cause.

**Acceptance**: Reject missing fields, out-of-range IDs, empty groups, invalid references, duplicates, port conflicts, invalid timers, and unsupported payload-limit, MTU, TP-toggle, and security-overhead fields cleanly without activating failed configs. Enforce identical ID ranges across config and runtime APIs (application Methods `1..=32766`, Events `32769..=65534`; reject reserved `0`, `32767`, `32768`, `65535`).

#### PR-006 Effective Configuration Query

**Requirement**: Document every configurable field's meaning, unit, valid range, and default, and provide redacted effective-config inspection offline without starting the daemon or binding ports. Keep internal segmentation policies out of user config while documenting payload reservation, direct UDP limits, and automatic TP rules.

**Acceptance**: Verify omitted, explicit-zero, special, and combined settings; confirm queried values match actual runtime behavior and redact sensitive fields.

#### PR-007 Runtime Application Attachment and Configuration

**Requirement**: Allow applications to connect dynamically after daemon startup with their own configs; validate compatibility against active config, rejecting conflicts clearly while keeping existing applications running.

**Acceptance**: Start daemon, attach multiple applications sequentially, verify conflict-free attaches succeed and conflicting attaches fail with actionable errors without disrupting active services.

### 2.3 Multi-Application Collaboration and Lifecycles

#### PR-008 Multi-Application Collaboration Within SDK

**Requirement**: Multiple local applications shall cooperatively publish members of the same service instance, appearing on the network as a single provider whose availability tracks active participating applications.

**Acceptance**: Two local applications cooperatively provide one instance; verify single external Offer, continuity while required capabilities remain, withdrawal when any required capability disappears, and recovery once restored.

#### PR-009 Service Operation Ownership

**Requirement**: Track explicit ownership for provide, use, publish, subscribe, and registration operations; duplicate requests, duplicate releases, and partial failures must be deterministic and isolated from other applications.

**Acceptance**: Test duplicate requests, duplicate releases, and mid-operation failures across all resource types, verifying isolation to the owning application.

#### PR-010 Exclusive Method Registration

**Requirement**: Within a daemon's `(domain, service, instance, major)`, at most one application may own a Method at a time. Ownership expires with the control session and must be re-registered on recovery.

**Acceptance**: Concurrent registrations yield exactly one winner; across daemon restarts, re-registration order determines ownership, old grants cannot accept new calls, and late replies cannot affect new calls.

#### PR-011 Application Exit, Control Loss, and Local Direct Transport

**Requirement**: On application exit or direct-peer failure, terminate affected traffic, clean up resources, and deliver clear outcomes to reachable callers while preserving shared capabilities for surviving applications. On control disconnect, revoke all direct grants immediately, fail pending calls, retain committed results, and disallow new calls, grants, or registrations while offline. Authorized local FF methods and subscribed events (including E2E) shall work directly without a prior RR call; simultaneous direct and centralized subscribers each receive exactly one notification. Fields, collaborative services, and remote traffic remain daemon-routed.

**Acceptance**: Induce control loss, daemon termination, direct disconnect, and application exit; verify single completion per call, token invalidation, and scoped cleanup.

#### PR-012 Startup, Shutdown, and Fresh Application Lifecycles

**Requirement**: Provide explicit ready and stopped states; withdraw cleanly per protocol on graceful shutdown. Re-attaching after exit starts a fresh lifecycle requiring explicit re-registration. After daemon restart, re-verify identity, ownership, and permissions before granting new direct channels without replaying historical calls.

Invalidated service tokens shall offer a bounded-deadline drain interface waiting for all callbacks tied to that token (covering callbacks queued or running during creation, failed cleanup, unsubscription, or unregistration) so token context can be freed safely without closing the entire application; callback accounting shall not depend on the registration table still existing.

**Acceptance**: Test startup failure, graceful stop, application restart, daemon-only restart, and differing recovery orders across unchanged, tightened, released, and reassigned ownership scenarios; verify bounded-deadline drain, timeout reporting, and safe context release when invalidated service tokens race with queued or active callbacks.

### 2.4 Service Provisioning and Discovery

#### PR-013 Offering and Withdrawing Services

**Requirement**: Support offering and withdrawing service instances with standards-compliant Offer, StopOffer, endpoints, and TTLs. Offering intent is separate from readiness: an instance becomes Available/Offered only when all required methods and Field initial values across collaborative providers are ready. One `(Service ID, Major, Instance ID)` is unique per VLAN with one external provider.

**Acceptance**: Verify offer, duplicate offer, withdrawal, and provider exit states and wire packets.

#### PR-014 Discovery and Version Matching

**Requirement**: Discover services by Service ID, Instance ID, and version with exact and wildcard matching. Incoming Finds use exact minor or standard wildcards rather than the consumer's minimum-compatible Offer rule. Multiple major versions of the same `(service, instance)` may coexist within one application with major preserved in calls and callbacks.

**Acceptance**: Verify multiple instances, versions (including multi-major coexistence within one application), exact/wildcard queries, and multi-domain isolation, confirming calls and callbacks preserve major version.

#### PR-015 TTL and Availability State

**Requirement**: Refresh service TTL on valid Offers and update availability on expiry, StopOffer, or confirmed endpoint loss, honoring normal, zero, and infinite special TTLs.

**Acceptance**: Use controlled clocks to test first discovery, renewal, expiry, StopOffer, and special TTLs.

#### PR-016 Discovery Timing

**Requirement**: Follow AUTOSAR Initial Wait, Repetition, and Cyclic Offer timers with per-service overrides (including random ranges for Initial Wait and multicast response delay) inheriting from domain defaults and built-in defaults, including setting the cyclic offer interval to `0` for a silent Main Phase after Repetition Phase (requiring an infinite lease TTL `0xFFFFFF` in SD-enabled domains). Ignore Finds during Initial Wait; implement half-cycle multicast optimization in Main Phase without a toggle when the cyclic offer interval is greater than `0`, and disable half-cycle multicast when the interval is `0` so valid Finds receive passive replies per spec. Omit active Find when unconfigured; respond to Offers immediately when subscription response delay is unconfigured. Periodic Offers and active Finds use the same address-family multicast destination, with the local SD port defaulting to the multicast destination port (issuing a warning on asymmetric test ports); unicast is used for Find replies, Subscribe, and ACK per spec, honoring SD Endpoint Option destination port overrides.

**Acceptance**: Run two instances with different timing schedules in one domain and verify state transitions, send times, silent Main Phase behavior, and suppression across availability, loss, and recovery.

#### PR-018 Peer Reboot and Recovery

**Requirement**: Detect peer reboots and drive state transitions, ordering, and timing per SOME/IP and SOME/IP-SD specifications.

**Acceptance**: Inject reboot flags, Session ID wraps/resets, and interleaved packets verifying spec-compliant transitions and outbound packets.

#### PR-019 Static Communication Configuration

**Requirement**: Non-SD domains require peer unicast addresses; SD-enabled consumers may declare interfaces only and bind endpoints from compatible Offers (never overriding received Offer endpoints with template ports). Support preconfigured endpoints and static subscriptions without SD, resolving coexistence conflicts per standard.

**Acceptance**: Verify SD-off static communication, loss/recovery, SD option precedence over static endpoints, and explicit logical SD peer binding vs. independent implicit static subscribers.

### 2.5 Event Publish and Subscribe

#### PR-020 Events and Eventgroups

**Requirement**: Map Events and Field notifiers to configured Eventgroups and translate application subscriptions accurately without expanding network subscriptions to unrelated Eventgroups.

**Acceptance**: Verify multi-event groups, multi-group events, shared local subscribers, and duplicate subscriptions.

#### PR-021 Subscription States

**Requirement**: Distinguish waiting-to-subscribe, pending-ACK, active, rejected, expired, and recovering states. Dynamic subscriptions become active on matching valid ACKs; static subscriptions activate per config.

Each domain's SD engine admits up to 1,024 logical peers (keyed by SD IP/port, honoring valid SD Endpoint Options): once full, unknown peers receive protective silence without evicting admitted peers, while capacity, active peer count, and drops remain inspectable; admitted peers still receive NACKs for unknown entries. Peer protocol state persists for the lifetime of the local SD instance and shall not reset sequence numbers via subscription expiry or idle eviction. See [standards.md](standards.md) for the deviation note.

**Acceptance**: Inject valid, invalid, duplicate, and late ACK/NACKs; fill the 1,024-peer table and verify new-peer protection, existing-peer continuity, SD Endpoint Option identity, and clean lifecycle reset on SD restart.

#### PR-022 Standard Renewal and Retries

**Requirement**: Renew subscriptions per SD TTL/state rules, perform missing-ACK recovery with configurable retry timers, and wait for all required TCP/TLS/DTLS connections and security associations before sending Subscribe.

**Acceptance**: Test missing ACKs, NACKs, late ACKs, special TTLs, and provider recovery checking timing, retry counts, and StopSubscribe/Subscribe sequences.

#### PR-023 Unsubscribe and Shared Subscriptions

**Requirement**: Unsubscribing ends only the caller's intent while preserving shared subscriptions for remaining local consumers; only the last consumer's exit triggers local cleanup and wire StopSubscribe.

**Acceptance**: Unsubscribe sequentially, repeatedly, and via crash; verify surviving consumers keep receiving and final teardown cleans up both ends.

#### PR-024 Subscription Transports and Endpoints

**Requirement**: Advertise required TCP/UDP endpoints for Eventgroup members and enforce unicast/multicast rules. Deliver events only to the Subscribe source IP unless alternate addresses are explicitly allowed on the domain. Reject subscriptions missing required endpoints, TCP connections, or security associations; reject invalid ACK options. Never treat DTLS-over-UDP as plaintext multicast.

**Acceptance**: Test UDP-only, TCP-only, mixed groups, missing TCP/TLS handshakes, endpoint changes, multicast transitions, optionless valid unicast ACKs, invalid ACK options, address-family mismatches, and fixed-server multicast without client unicast endpoints (while still requiring unicast endpoints for Field initial values).

#### PR-025 Publishing and Fan-Out

**Requirement**: Fan out published data to active subscribers scoped by service instance, event, source, and domain. Bind publishes to the active offer generation (and Field updates to registration handles) so queued work never leaks across withdrawing/re-offering or unregistering/re-registering and completion callbacks fire at most once.

**Acceptance**: Concurrent multi-instance/multi-peer publishing, unregistered publishes, unsubscribe/expiry/reboot transitions, and offer-generation isolation.

#### PR-026 Notification Transport Semantics

**Requirement**: Follow transport semantics for delivery, ordering, and errors while letting applications observe subscription status and concrete message delivery independently.

**Acceptance**: Inject packet loss, duplication, reordering, and receive errors per transport and verify independent observation of status vs. payload delivery.

### 2.6 Method Communication

#### PR-027 Request-Response Calls

**Requirement**: Dispatch RR calls to the owning handler and correlate Response or Error back to the caller with exactly one final outcome. Support budget-bounded deferred response handles that may be handed to application threads (including for Field setters, updating cached value only on valid success), ensuring late replies after timeout or cancellation never alter completed outcomes.

**Acceptance**: Concurrent multi-application calls with out-of-order replies covering success, non-zero application return codes, protocol `ERROR` replies, and deferred completion/timeout/cancellation races.

#### PR-028 Fire-and-Forget Calls

**Requirement**: Support FF calls returning local admission/send status with no wire Response/Error from the receiver, clearly separating local send outcome from remote execution.

**Acceptance**: Cover normal FF, unavailable service, unknown method, invalid payload, and resource exhaustion.

#### PR-029 Request Correlation

**Requirement**: Correlate replies accurately across multiple applications, peers, concurrency limits, ID wrap-around, and reconnects. Replies arriving before full request transmission cannot succeed. Support a configurable Client ID prefix for vehicle-wide isolation, reporting explicit resource exhaustion rather than reusing IDs that may collide with late replies.

**Acceptance**: Test concurrency ceilings, Session ID wrap, identical IDs from distinct peers, premature/duplicate/late replies, and reconnects.

#### PR-030 Timeouts and Cancellation

**Requirement**: Enforce configurable RR timeouts and explicit cancellation with single-outcome arbitration against replies and disconnects, accurately reflecting uncertain remote execution.

**Acceptance**: Test silence, boundary-time replies, cancel vs. reply races, and post-disconnect late replies.

#### PR-031 Method Errors and Handler Resilience

**Requirement**: Report missing service, missing handler, overload, timeout, disconnect, malformed payload, and application errors accurately. Preserve wire `RESPONSE` (even with non-zero codes) vs. `ERROR` explicitly across Rust, C99, and C++17 APIs. Handler exit terminates affected work without disrupting other methods or events.

**Acceptance**: Inject every error category, verify local errors and wire return codes, and stop one method owner while verifying surviving traffic.

### 2.7 Field Communication

#### PR-032 Field Capability Combinations

**Requirement**: Support any non-empty combination of Getter, Setter, and Notifier with explicit IDs and access rules.

**Acceptance**: Test read-only, write-only, notify-only, and full Fields plus invalid empty/conflicting configs.

#### PR-033 Field Current Value

**Requirement**: Serve Getters, Setter actual values, and Notifier initial values from application-provided current values. Unregistering a required Field withdraws service availability; pausing an offer preserves registration and value until unregister or exit.

**Acceptance**: Verify Getter, Setter, initial value, and pause/resume preservation.

#### PR-034 Getter and Setter

**Requirement**: Getters accept empty payloads and return current values; Setters return the actual stored value (potentially normalized/clamped by application logic) and reject disallowed operations per spec.

**Acceptance**: Verify Setter clamping reflected in subsequent Getter/Notifier values, read-only rejections, and invalid payloads.

#### PR-035 Field Initial Notifications

**Requirement**: Send initial value via unicast immediately after ACK for new Field subscriptions; never send initial values for plain Events; follow standard rules for renewals and StopSubscribe+Subscribe sequences.

**Acceptance**: Verify plain Events, new Field subs, renewals, stop+resubscribe, multi-group Fields, and lost-ACK retries.

#### PR-036 Field Updates and Notifications

**Requirement**: Broadcast Field updates per standard Event/Field rules on application update requests, honoring initial-value and renewal semantics.

**Acceptance**: Verify known payloads across new subs, renewals, and network/peer recovery.

### 2.8 Network and Protocol Behavior

#### PR-037 Standard Message Handling

**Requirement**: Encode and decode SOME/IP headers, lengths, versions, message types, and return codes accurately across all valid and invalid combinations.

**Acceptance**: Validate send and receive against independent test vectors covering min/max lengths, truncated headers, version mismatches, and type/return-code combinations.

#### PR-038 UDP Message Boundaries

**Requirement**: Parse single or concatenated SOME/IP messages per UDP datagram. Outbound plaintext UDP uses a 1,400-byte direct ceiling (tightened for DTLS overhead); larger single messages use TP (`PR-043`), while multiple small messages exceeding datagram limits split across datagrams without invoking TP.

**Acceptance**: Test multi-message datagrams, truncation, trailing bytes, IPv4/IPv6/DTLS limits, TP threshold, and datagram splitting.

#### PR-039 TCP Communication

**Requirement**: Support standard TCP connection lifecycle, stream framing, split reads, coalesced frames, and error/disconnect handling.

**Acceptance**: Feed byte-by-byte headers, split payloads, coalesced frames, and mid-stream closes.

#### PR-040 Service Instance Endpoints

**Requirement**: Enforce distinct server ports per Instance of the same Service on one ECU while allowing compliant port sharing across services with independent user lifecycles.

**Acceptance**: Verify multi-instance port isolation, legal shared endpoints, and last-user teardown.

#### PR-041 IP Configuration and Network Communication

**Requirement**: Support configured target IPs across UDP, TCP, multicast, multi-NIC, and VLAN setups with per-domain configurable UDP/DTLS and TCP/TLS application socket buffer requests (omitting settings preserves default OS behavior, and offline inspection displays requested sizes or notes OS-managed defaults). Report requested and kernel-reported buffer sizes and warn when either direction is limited on an active UDP/DTLS application socket. Expose cumulative receive drops per socket where supported and distinguish unavailable measurements from zero.

**Acceptance**: Verify multi-IP/VLAN routing, interface/multicast isolation, and socket buffer defaults, overrides, and invalid-value rejections. Compare status with kernel readback and verify drop attribution across receive queue overflow and socket replacement.

#### PR-042 Network Up and Down

**Requirement**: Detect interface up/down events and transition SD, offers, connections, and subscriptions per spec, restoring active intent automatically when interfaces return.

**Acceptance**: Toggle links and IP addresses before and after startup, verifying state transitions, timers, cleanup, and isolation of unaffected domains.

### 2.9 Large Messages and SOME/IP-TP

#### PR-043 Large Message Transport

**Requirement**: Automatically segment UDP/DTLS messages exceeding the direct boundary (1,400 B plaintext, 1,392 B non-final segments; tightened for DTLS; no TP on TCP/TLS) using SOME/IP-TP and deliver complete reassembled application payloads. Accept payloads up to protocol length limits governed only by available buffer/queue budgets with no arbitrary fixed user toggle.

**Acceptance**: Test 1,399/1,400/1,401 B and large payloads across IPv4/IPv6/DTLS, budget exhaustion recovery, and pcap verification of TP headers/offsets/alignment.

#### PR-044 Segment Reassembly

**Requirement**: Validate segment identity, offsets, lengths, and completeness across ascending/descending order, duplicates, overlaps, and invalid segments. Tolerate bounded out-of-order arrival within timeout (documented deviation from strict gap cancellation in [standards.md](standards.md)).

**Acceptance**: Inject all segment ordering and fault patterns verifying delivery, cancellation, isolation, and cleanup.

#### PR-045 Reassembly Timeout

**Requirement**: Support configurable reassembly timeout per domain, discarding incomplete messages and freeing buffers once idle time elapses.

**Acceptance**: Verify two distinct timeout values, boundary arrivals, and timely cleanup.

#### PR-046 Large Message Capacity and Resource Behavior

**Requirement**: Never substitute an arbitrary fixed single-message cap for resource reservations. Bound queues, in-flight payloads, Field caches, and TP reassembly by both cumulative byte and object/concurrency budgets, reserving before payload allocation and releasing as buffer references drop. Result callbacks reserve a result slot and account actual payload size on arrival, still delivering an explicit failure if byte budget is insufficient. Failed Field updates retain the prior value; cancellation, timeout, exit, and drops must never leak budgets. Measure capacity and resource behavior under mixed single-message, multi-peer, incomplete-reassembly, and regular-message workloads and benchmark against peer stacks.

**Acceptance**: Combine regular direct messages, multi-segment payloads exceeding the single-datagram direct boundary, incomplete segments, huge offsets, multi-peer loads, cumulative budget exhaustion and recovery, reassembly completion allocation failure, retained slices, and clean exit (`Q01`/`Q02`).

### 2.10 Application Data, Interoperability, and Serialization

#### PR-047 Byte-Stream Communication

**Requirement**: Carry opaque byte payloads faithfully across Methods (RR/FF), Events, Fields, and automatic TP without exposing segmentation to applications; applications define payload semantics.

**Acceptance**: Verify empty, arbitrary binary, boundary-length, and large payloads end to end.

#### PR-048 Protocol Validation and Interoperability

**Requirement**: Separate protocol errors from application errors, validate payload formats against standard type and serialization rules, and enforce domain return-code receive policies (low-6-bit vs. full-byte) across UDP, TCP, TP, TLS, and DTLS (not SD or outbound encoding), keeping normalized message-type and return-code checks active in low-6-bit mode.

**Acceptance**: Verify header, length, message-type, payload-byte, and standard-type interoperability plus invalid-data rejection, and test `0xC0`/`0xC1` return-code edge cases under both modes.

#### PR-064 Standard Data Types, Serialization, and E2E Protection

**Requirement**: Support all SOME/IP standard data types and serialization rules (byte order, length, alignment, encoding, and composition) via lightweight schema-driven codegen (`someipx-gen`) producing Rust, C99, and zero-dependency C++17 header codecs (`ara::com` Proxy/Skeleton codegen remains out of scope per Section 1.5).

When E2E is enabled, applications continue sending and receiving raw application payloads while Rust, C99, and C++17 APIs expose per-frame check status, reception state-machine status, and SOME/IP application return code separately. Servers either return a configured error or pass failed requests to the handler. Methods, FF requests, Events, and Fields all support per-member protection; source-identified method replies match their originating request across concurrent and deferred replies. Ordinary profiles protect from Request ID through the end of the payload while method-specific profiles protect the wire payload only; IPC and local direct channels carry real protected payloads with full verification in the receiving application. Each notification or Field update is protected once on the publisher, sharing a single counter and Session ID forwarded verbatim by the daemon.

**Acceptance**: Verify the full type catalog across normal, boundary, and malformed inputs confirming consistent Rust, C99, and C++17 codec behavior and independent-peer roundtrips; verify all 12 E2E profiles across standard vectors, tampering, counter wrap, recovery, TP/Field/multi-source concurrency, and TC8 E2E cases.

### 2.11 Security and IAM Extensibility

#### PR-049 External IAM Extension Hook

**Requirement**: Preserve unforgeable operation context (trusted network source, local session, transport, correlation IDs, trace ID, suggested deadline) for future external IAM integration, with actual deadlines governed by the stack's monotonic clock.

**Acceptance**: Verify contract and context propagation using a test IAM stub.

#### PR-050 Malformed Input Defense

**Requirement**: Handle malformed network, IPC, and config inputs safely with zero panics, out-of-bounds reads, hangs, or unbounded memory growth.

**Acceptance**: Run boundary, mutation, and mixed valid/invalid stress tests verifying survival, budgets, and uninterrupted healthy traffic.

#### PR-051 TLS and DTLS Secure Transport

**Requirement**: Support TLS over TCP and DTLS over UDP with configurable credentials, trust material, and CRLs, enforcing security association prerequisites before secure subscriptions.

**Acceptance**: Exchange SOME/IP traffic over TLS and DTLS with an independent peer across valid/failed handshakes, teardown, and reconnect.

#### PR-052 Diagnostic Data Protection

**Requirement**: Redact sensitive application payloads and credentials in logs, metrics, and snapshots, bound output volume, and keep core communication running if log I/O fails.

**Acceptance**: Inject sensitive application inputs, high error rates, blocked output, and full disk verifying redaction, rate limits, and uninterrupted application traffic.

### 2.12 Logging, Status, and Diagnostics

#### PR-053 Logging and Fault Correlation

**Requirement**: Provide a single lightweight, pluggable logging pipeline shared by the daemon and SDK applications: default output goes directly to `stderr` without implicitly creating local files or background log threads; explicit bounded rotating file output, external log callbacks (Rust/C/C++17), and host log-facade bridging (such as `ara::log`, DLT, QNX `slog2`, host tools, or third-party loggers) are first-class backends. Every record includes wall-clock time, node-wide monotonic milliseconds, level, target, PID, and originating OS TID, with dynamic level and module-prefix filtering via environment variables, SDK APIs, and runtime daemon control commands without restarting the daemon.

**Acceptance**: Verify default `stderr` output (zero files or sink threads), explicit rotating files, external callbacks (with sanitization, truncation, and pre-format level filtering), environment/runtime filter changes with timed auto-revert, cross-process call correlation across centralized and direct paths, and uninterrupted traffic under log I/O failures.

#### PR-054 Status and Diagnostics

**Requirement**: Provide read-only status snapshots and diagnostic tools inspecting applications, services, endpoints, connections, subscriptions, pending calls, and capacities with redaction.

**Acceptance**: Cross-check snapshots against live state and diagnose conflicts, rejected subscriptions, and capacity faults.

#### PR-055 Runtime Metrics

**Requirement**: Expose counters for communication health, errors, timeouts, resource usage, and recovery.

**Acceptance**: Verify metrics under known workloads, concurrency, restarts, and concurrent reads.

#### PR-056 Status and Readiness

**Requirement**: Report liveness, core readiness, and per-service/connection/domain runtime status separately; let applications distinguish control loss, direct disconnect, and centralized availability. Dispatch application callbacks, control status, method results, and loss warnings on separate lanes so saturated application workers do not block control, result, or warning delivery.

**Acceptance**: Inject single-service loss, domain loss, saturated application callbacks, diagnostic failure, and daemon disconnect verifying accurate scoped status reporting and callback-lane isolation.

## 3. Acceptance, Quality Targets, and Traceability

Quantitative targets and traceability requirements are numbered alongside functional requirements and tracked in [progress.md](progress.md).

### PR-057 Performance Measurement and Benchmarking

**Requirement**: Measure latency, throughput, CPU, and memory under fixed target hardware, network, and workload conditions and benchmark against peer stacks to establish performance thresholds. Support zero-code-change per-service/method timed latency tracing (default off, no application payloads logged) breaking down provider receive, SDK callback, reply submission, and transmit stages, including an authorized bounded option to temporarily suspend local direct method routing for sampling and automatically restore direct transport on window expiry or early diagnostic disconnect.

**Acceptance**: Benchmark small-payload, large-payload, concurrent, and multi-subscriber workloads (`Q01`) and verify trace filtering, incomplete/dropped accounting, and automatic stop.

### PR-058 Capacity and Resource Measurement

**Requirement**: Measure ceilings and memory footprint across applications, services, subscriptions, pending calls, queued data, and TP reassembly, determining capacity targets from target-hardware measurements and peer comparisons (`Q02`).

**Acceptance**: Sweep each dimension individually and combined, recording throughput, memory, errors, and post-test cleanup.

### PR-059 Standard Overload Behavior

**Requirement**: Follow SOME/IP and SOME/IP-SD overload rules: within the `PR-021` peer cap, queue/notification exhaustion must never drop required Subscribe ACK/NACKs, blocked replies send once writable preserving per-peer order without stalling other peers, and Session/Reboot advance only on actual successful writes.

**Acceptance**: Combine full queues, blocked writes, send errors, and multi-subscribe datagrams verifying zero lost replies, continuous Session IDs, ACK-before-initial-value ordering, and bounded memory.

### PR-060 Mixed Workload Measurement

**Requirement**: Deliver repeatable latency, throughput, error, and resource metrics under concurrent applications, peers, slow receivers, large payloads, and malformed input.

**Acceptance**: Measure and benchmark healthy application traffic under mixed stress to establish `Q01`/`Q02`.

### PR-061 Long-Term Stability

**Requirement**: Maintain stable memory and FD usage across sustained operation and repeated lifecycle churn, establishing duration, churn-cycle, and recovery bounds from target-hardware endurance tests and peer comparisons (`Q03`).

**Acceptance**: Run continuous traffic with repeated attach/exit, offer/withdraw, subscribe/unsubscribe, timeouts, reboots, and network toggles, verifying flat steady-state memory and clean teardown.

### PR-062 Network Interface Unavailability Handling

**Requirement**: Monitor interface availability continuously and process loss per protocol; handle protocol-level disconnects per standard timers.

**Acceptance**: Inject interface loss and measure SDK detection, state update, and callback notification latency; verify protocol-level disconnects separately per standard.

### PR-063 Independent Interoperability and TC8 Qualification

**Requirement**: Verify interoperability against an independent SOME/IP peer and execute the OPEN Alliance TC8 v3.0 SOME/IP conformance specification.

**Acceptance**: Verify service discovery, Events, RR/FF, Fields, TCP/UDP, multicast, TP, standard-type serialization, and TC8 v3.0 Server/ETS suites with archived configs, captures, and per-case results.

### PR-065 Standards Traceability

**Requirement**: Annotate standard protocol implementations with exact AUTOSAR document/clause IDs and maintain baseline, review scope, and deviations in [standards.md](standards.md).

**Acceptance**: Navigate from protocol code to spec clauses and read complete review/deviation summaries in [standards.md](standards.md).

### 3.1 Quantitative Targets

| ID | Target & Determination | Measurement Conditions |
| --- | --- | --- |
| Q01 | Meet latency, throughput, and memory ceilings without regressions or sacrificing correctness/bounds. Current constrained ARM64 Linux reference baseline: local direct small-payload (64 B–1,400 B) 1-client P50 `<= 100 µs` and `>= 10,000 calls/s`, 64 KiB `>= 4,500 calls/s`; cross-node LAN small-payload single-call provider processing on the order of `100 µs`, zero-error concurrent and 64 KiB TP delivery; provider RSS `<= 20 MiB`. Final ECU absolutes confirmed on target hardware | Fixed OS, CPU, governor, network, MTU, payload, concurrency, application/subscriber count, warmup, and sample size |
| Q02 | Capacity and resource ceilings confirmed from target-hardware measurements and peer comparisons | Individual and combined sweeps of applications, services, subscriptions, calls, buffers, and TP |
| Q03 | Endurance duration, churn cycles, and resource recovery bounds confirmed from target-hardware endurance tests and peer comparisons | Sustained communication interleaved with attach/exit, timeouts, reboots, and link toggles |
| Q04 | 200 ms target for interface-loss handling (measurement endpoints TBD; see Section 5) | Fixed link-loss injection and OS conditions recording SDK detection and notification latency |
| Q05 | Independent-peer byte-stream and typed interoperability plus OPEN Alliance TC8 v3.0 SOME/IP suites | Fixed independent peer, schema, tool versions, configs, and archived results |

## 4. Acceptance Scenarios

Every requirement has normal, boundary, and fault test cases; these end-to-end scenarios verify cross-cutting combinations:

| Scenario | Expected Outcome |
| --- | --- |
| SDK Integration & Delivery | Daemon runs, Rust/C99/C++17 SDK interfaces link cleanly, developers build and run standalone applications |
| Multi-Platform & Embedded | Linux, QNX, Android Automotive, macOS, Windows, and target `aarch64` complete core traffic with resource measurements |
| Runtime Attachment | Conflict-free dynamic attach succeeds; conflicting attach fails cleanly without affecting live applications |
| Multi-App Collaboration | Multiple local applications present one external provider; Method ownership conflicts resolve deterministically |
| Exit & Re-Attach | Clean teardown on exit; re-attach starts a fresh lifecycle isolated from stale calls/replies |
| Shared Event Subscriptions | Independent subscribe/unsubscribe; last exit triggers wire StopSubscribe and cleanup |
| Peer Reboot | Spec-compliant detection, state transitions, timers, and outbound packets |
| Subscription ACK Faults | Lost ACK, NACK, late ACK, renewal, and resubscribe follow spec |
| Method Races & Timeouts | Concurrency, out-of-order replies, cancel, timeout, late replies, and ID wrap yield one exact outcome |
| Field Communication | Getter/Setter/Notifier combinations, values, initial values, and updates conform to spec |
| Large-Message Mixed Load | Automatic TP above direct limit with no user toggles; bounded budgets and clean mixed-load behavior |
| Network Up/Down | Accurate detection and spec-compliant discovery, offer, connection, and subscription transitions |
| TLS & DTLS | Independent peer exchange across success and failure paths with fail-closed behavior |
| Malformed Input & Overload | Safe handling, spec-compliant overload behavior, and uninterrupted healthy traffic |
| Static Communication | Static endpoints/subscriptions work without SD and resolve mixed SD conflicts per spec |
| Interop & Benchmarking | Independent-peer interoperability and paired benchmarking under identical workloads |
| Standard Serialization & TC8 | Full standard type serialization and OPEN Alliance TC8 v3.0 SOME/IP test suites pass |

## 5. Open Items & Future Quantification

### 200 ms Interface-Loss Measurement Boundaries

The **200 ms target applies to network interface unavailability**. Exact start/end points remain to be finalized (physical link loss vs. OS notification as start; daemon update vs. SDK application callback as end) and applied uniformly across `PR-042`, `PR-062`, and `Q04`. Protocol-level disconnects and recovery are qualified separately per specification.

### Performance & Target ECU Environment

Remaining `Q01` absolutes plus `Q02` and `Q03` thresholds will be finalized on target ECU hardware against peer benchmarks, together with concrete `Q05` external peer qualification environments.
