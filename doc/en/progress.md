# Implementation Progress & Requirement Status

English | [简体中文](../progress.md)

This document tracks the implementation status, validated scope, and remaining work for all 64 product requirements. See [requirements.md](requirements.md) for definitions, [design.md](design.md) for architecture, and [standards.md](standards.md) for standards review scope.

## 1. Current Summary

The core daemon-centric and local-direct communication stack is implemented and validated:

- Resident daemon (`someipxd`) runs stably with local IPC; the OS-independent protocol state machines live in `crates/protocol`, and each domain shard runs exclusively on its owning reactor thread;
- Rust, C99, and C++17 RAII applications attach independently for SOME/IP-SD discovery, events, RR/FF methods, and Field getter/setter/notifier operations;
- Supports UDP, TCP, transparent SOME/IP-TP segmentation/reassembly, and TLS/DTLS secure channels;
- Ships `someipx-gen` (`.sidl` + `profiles.toml`) for cross-language Rust, C99, and zero-dependency C++17 RAII (`--cpp-header`, `-std=c++17 -fno-exceptions -fno-rtti` compatible) standard-type serialization;
- Current `v0.4.0` passes full local regression (including the 135-case local TC8 §5.1.6 ETS suite in `scripts/test.sh`), offline multi-node deterministic simulations, all 10 `cargo-fuzz` targets, and offline SDK packaging checks. Earlier Linux ARM64 ↔ `x86_64` physical dual-node validation (functional, E2E, security, performance tiers, and 6-hour physical soak), bidirectional vSomeIP 3.8.0 interoperability, TC8 §5.1.5 Server, and the 137-case alternate-IP TC8 §5.1.6 ETS run were measured on prior releases and await re-verification on `v0.4.0`.

### 1.1 Current Known Limitations & Remaining Work

1. **Cross-platform deployment**: Validated primarily on macOS and Linux (`x86_64`/`aarch64`); Windows daemon local IPC, QNX vendor SDP builds, Android Automotive on-device verification, and target automotive ECU qualification remain open (`PR-001`).
2. **Cross-node re-validation & commercial peer interop**: The prior-release physical dual-node validation, bidirectional vSomeIP 3.8.0 interoperability, TC8 §5.1.5 Server, and 137-case alternate-IP ETS run await re-verification on `v0.4.0`; commercial AUTOSAR CP/AP stack interoperability and target ECU qualification remain open (`PR-063`, `PR-064`).
3. **Endurance & target ECU thresholds**: Local and cross-node measurements on reference Linux hardware meet the current `Q01` reference baseline, while >8 h endurance runs, physical NIC 200 ms interface-loss measurement, and final target ECU `Q01`–`Q04` qualification remain open (`PR-057`, `PR-058`, `PR-060`, `PR-061`, `PR-062`).

## 2. Status Definitions

| Status | Meaning |
| --- | --- |
| **Implemented** | Core code paths complete; unit tests and local integration suites pass |
| **Partial** | Core scenarios work; additional features, platform support, or target qualification remain |
| **Not Implemented** | Implementation not yet written or interface types only |

"Implemented" reflects coverage by the current test suite and does not imply final qualification on target automotive ECUs; the "Remaining Work" column below lists only specific gaps beyond general target-ECU qualification, using "—" where no local blockers remain.

## 3. Requirement Status Overview

Of 64 requirements: **57 Implemented**, **7 Partial**, **0 Not Implemented**.

### 3.1 Runtime Environment, Attachment, and Configuration

| Requirement | Status | Current Status & Tested Scope | Remaining Work |
| --- | --- | --- | --- |
| PR-001 Phase 2 Target Platform Support | Partial | macOS and Linux pass local regressions, and cross-built packages passed [physical dual-node validation](validation/local.md#physical-dual-node-validation); Windows GNU passes [cross-target packaging](validation/local.md#cross-target-packaging-validation); Android platform conditional compilation and abstraction layer are ready | Windows local IPC backend, QNX vendor SDP build, Android on-device verification, and automotive `aarch64` resource qualification |
| PR-002 Independent Application Attachment | Implemented | Multi-application RR/FF, Event, and Field isolation verified locally | Complex physical multi-topology verification |
| PR-003 SDK Delivery and Documentation | Implemented | Rust/C99 SDK, zero-dependency C++17 RAII header (`someipx.hpp`), relocatable CMake/`pkg-config` descriptors, examples, and bilingual manual complete; packaging, extracted build-and-run checks, and C/C++ ASAN/UBSAN checks pass ([package validation](validation/local.md#23-c-sdk-and-package-validation)) | Windows target-node execution |
| PR-004 Independent Configuration Composition | Implemented | Order-independent merge and conflict pinpointing verified | — |
| PR-005 Configuration Validation | Implemented | Provider/consumer declarations, eventgroup derivation, dynamic SD endpoints, reserved IDs, socket buffers, `tcp_keepalive`, `multicast_ttl`, silent Main Phase (`cyclic_offer_ms = 0` requiring infinite TTL), `tp_separation_time_us`, and deployment-only `[runtime]` limits verified | — |
| PR-006 Effective Configuration Query | Implemented | `someipxctl config check` prints redacted merged ports, eventgroups, inherited timing, socket buffers, keepalive, TP pacing, `[runtime]` limits, and warnings offline | — |
| PR-007 Runtime Application Attachment | Implemented | Dynamic attach and conflict rejection without impacting active applications verified | — |
| PR-008 Multi-App Collaboration | Implemented | Multi-application cooperative providing, all-or-nothing readiness, and exit withdrawal verified | Physical multi-node collaboration |
| PR-009 Service Operation Ownership | Implemented | Ownership tracking, duplicate requests/releases, and failure isolation verified | — |
| PR-010 Exclusive Method Registration | Implemented | Exclusive Method ownership holds within sessions and across `SIGKILL` daemon restarts (single winner on concurrent races, old token/grant invalidation, and strict isolation of pre-restart deferred replies) | — |
| PR-011 Exit, Control Loss & Local Direct | Implemented | Direct grants, centralized fallback, control-loss revocation, standalone FF, simultaneous fan-out across local direct, local centralized, and remote UDP/TCP subscribers (including E2E `P04` and UDP TP exact-once delivery), and clean exit resource zeroing verified | Windows/QNX direct backend |
| PR-012 Startup, Shutdown & Lifecycle | Implemented | Concurrent close, bounded service-token callback drain and release guards, embedded `DaemonBuilder` + `sd_notify` (`READY=1`/`STOPPING=1` and `CoreHealth`-coupled `WATCHDOG=1` stopping immediately on task failure or reactor liveness timeout), post-restart policy-tightening sync, and varied recovery orders verified | — |

### 3.2 Discovery, Events, and Subscriptions

| Requirement | Status | Current Status & Tested Scope | Remaining Work |
| --- | --- | --- | --- |
| PR-013 Offer & Withdraw | Implemented | Offer/StopOffer, all-or-nothing readiness trigger, and withdrawal isolation verified locally and in interop | — |
| PR-014 Discovery & Version Matching | Implemented | Exact/wildcard queries, minor filtering, multi-major coexistence within one application, and cache-full policies verified | Multi-domain physical network verification |
| PR-015 TTL & Availability | Implemented | Discovery, renewal, TTL expiry, and notification ordering verified with controlled clocks and dual-node tests | — |
| PR-016 Discovery Timing | Implemented | Initial Wait, repetition intervals, Main Phase half-cycle unicast/multicast replies, `cyclic_offer_ms = 0` silent Main Phase, and asymmetric test ports verified | — |
| PR-018 Peer Reboot & Recovery | Implemented | Session/Reboot detection, route cleanup, Find halt, and resubscription verified | — |
| PR-019 Static Configuration | Implemented | Static RR/FF/Field and dynamic SD coexistence override verified | — |
| PR-020 Events & Eventgroups | Implemented | Single/multi-group mapping, 17-group concurrent multicast, and resubscribe verified against an independent peer | — |
| PR-021 Subscription States | Implemented | ACK/NACK checks, 1,024-peer cap protection, overflow rejection, and recovery retries verified (see [deviations](standards.md#intentional-deviations)) | — |
| PR-022 Renewal & Retries | Implemented | Retry counts, ACK exhaustion, late ACK recovery, and mixed-transport connection readiness verified | Long-run physical link fault combinations |
| PR-023 Unsubscribe & Shared Subs | Implemented | Ref-counted shared subscriptions, last-exit StopSubscribe, and resubscribe isolation verified | — |
| PR-024 Subscription Transports & Endpoints | Implemented | Source/allowlist validation, fixed-multicast exception, IPv4/IPv6 multicast, and link-local addresses verified | — |
| PR-025 Publish & Fan-Out | Implemented | Queue-full admission, offer-generation and handle isolation, collaborative gating, multi-target fairness, and deadline cancellation verified | — |
| PR-026 Notification Semantics | Implemented | Source/ID filtering, Notification Session allocation, and partial TP counters verified | — |

### 3.3 Method Calls

| Requirement | Status | Current Status & Tested Scope | Remaining Work |
| --- | --- | --- | --- |
| PR-027 Request-Response Calls | Implemented | Local and cross-node RR, out-of-order and duplicate reply correlation, deferred reply handles, and streamlined proxy reply handling verified | — |
| PR-028 Fire-and-Forget Calls | Implemented | Zero wire replies, local queue rejections, and local vs. remote outcome separation verified | — |
| PR-029 Request Correlation | Implemented | Configurable Client ID prefix, ID allocation/cooldown, and premature/reused reply isolation verified | — |
| PR-030 Timeouts & Cancellation | Implemented | Early-deadline wakeup, cancellation, late replies, disconnect, post-connect/post-writable expired-packet suppression on outbound UDP, E2E timeout status, and dropped-future token drain verified | — |
| PR-031 Method Errors | Implemented | Explicit `RESPONSE` vs. `ERROR` in Rust/C99/C++17, reserved-code rejection, and handler-exit isolation verified | — |

### 3.4 Fields

| Requirement | Status | Current Status & Tested Scope | Remaining Work |
| --- | --- | --- | --- |
| PR-032 Field Combinations | Implemented | All valid Getter/Setter/Notifier combinations and reserved-ID rejections verified | — |
| PR-033 Field Current Value | Implemented | Cache reads, pause/resume value preservation, and unregister release verified | — |
| PR-034 Getter & Setter | Implemented | Serialized Setters, application value clamping, deferred completion, and Getter readback verified | — |
| PR-035 Field Initial Values | Implemented | Post-ACK unicast initial value, static/dynamic cache-full protection/recovery, and no plain-event replay verified | — |
| PR-036 Field Updates & Notifications | Implemented | Stored-value broadcast, collaborative pause, and recovery initial-value replay verified | — |

### 3.5 Protocol and Transport

| Requirement | Status | Current Status & Tested Scope | Remaining Work |
| --- | --- | --- | --- |
| PR-037 Standard Message Handling | Implemented | Header, length, version, and error combinations pass unit and independent-peer checks | — |
| PR-038 UDP Message Boundaries | Implemented | Multi-message datagrams, 1,400 B direct limit, and malformed isolation verified | — |
| PR-039 TCP Communication | Implemented | Client connection reuse, keep-open on StopOffer, stream framing, and domain `tcp_keepalive` verified | Physical link-drop timeout verification |
| PR-040 Service Instance Endpoints | Implemented | Shared endpoints across services, multi-instance port isolation, and last-user teardown verified | Physical multi-NIC and VLAN hardware |
| PR-041 IP Config & Communication | Implemented | IPv4/IPv6 unicast/multicast, `multicast_ttl`, Linux non-`lo` interface binding and 802.1Q VLAN isolation, per-domain socket buffer requests/readback warnings, and Linux receive drop counters verified ([application socket buffers](validation/local.md#application-socket-buffers)) | Physical multi-NIC/VLAN switching and explicit buffer checks on other Phase 2 OSes |
| PR-042 Network Up & Down | Implemented | Route event monitoring, per-domain offline/recovery, and interface-loss notifications verified | Physical link-loss end-to-end tests |
| PR-043 Large Message Transport | Implemented | Automatic SOME/IP-TP (0 B to hundreds of KiB), domain/service/member `tp_separation_time_us` pacing, idle small-payload direct send, and Linux `sendmmsg` TP batching verified ([core runtime unit tests](validation/local.md#21-protocol-and-core-runtime-unit-tests)); [connected UDP batch reassembly](validation/performance.md#tp-batch) verified on Linux ARM64 VM | Sustained concurrent large-payload traffic |
| PR-044 Segment Reassembly | Implemented | Out-of-order, duplicate, missing, and multi-peer parallel reassembly verified (bounded out-of-order noted in [deviations](standards.md#intentional-deviations)) | — |
| PR-045 Reassembly Timeout | Implemented | Per-domain timeout cleanup (including under delivery backpressure) verified locally and in the 6-hour dual-node soak | Other Phase 2 target platforms |
| PR-046 Capacity & Resources | Implemented | Concurrent TP growth/expiry accounting, slice-hold reuse protection, deployment-only `[runtime]` limits, per-session resource isolation quotas (isolating overflowing sessions and returning to zero on exit), and per-instance C SDK staging caps verified | Multi-peer mixed-load benchmarks |
| PR-047 Byte-Stream Communication | Implemented | Byte-stream IPC/API verified across all four communication patterns including transparent TP | — |
| PR-048 Protocol Validation & Interop | Implemented | Independent peer and offline suites cover SD option bounds, TP overlap, nested payloads, bitfields, and 12-profile E2E mutations; virtual-clock protocol/runtime simulations, four bounded concurrency models, and all 10 `cargo-fuzz` targets pass with zero crashes | Sustained multi-hour fuzzing campaigns and external-peer re-runs on `v0.4.0` |

### 3.6 Extensibility, Security, and Diagnostics

| Requirement | Status | Current Status & Tested Scope | Remaining Work |
| --- | --- | --- | --- |
| PR-049 External IAM Hook | Implemented | Unforgeable context propagation and policy extension contract verified via test stub | Target vehicle IAM integration |
| PR-050 Malformed Input Defense | Implemented | Seeded mutations, all 10 `cargo-fuzz` targets (including stateful and multi-node integrated targets) with zero crashes, randomized HashDoS defense, 7 C99/C++17 ASAN+UBSAN verification binaries, concurrent TP/DTLS/slow-handshake/malformed-packet floods, and [6-hour physical soak](validation/performance.md#six-hour-physical-soak) fault injection all pass | Sustained multi-hour fuzzing and physical-NIC flood observation |
| PR-051 TLS & DTLS | Implemented | mTLS validation, RFC 6347 stateless DTLS cookie exchange, slow-handshake cancellation, weak-cipher exclusion, online cert/CRL reload, and software PKCS#11 handshake/reload verified; [physical dual-node validation](validation/local.md#physical-dual-node-validation) verified bidirectional secure traffic and invalid-cert rejection | Physical hardware HSM, other Phase 2 platforms, and third-party secure interop |
| PR-052 Diagnostic Data Protection | Implemented | Snapshot redaction, zero payload/key retention in logs and flight recorder, and log-failure communication resilience verified | Real full-storage recovery re-check |
| PR-053 Logging & Fault Correlation | Implemented | Unified pluggable logging pipeline (default `stderr`, explicit rotating files, Rust/C/C++17 callbacks, dual timestamps, rate limiting, live level control), zero-disk-I/O flight recorder (`someipxctl events`), cross-process call correlation (`peer`/`cli`/`ses` and `call_reason` mapping), and redacted fault logging verified locally | Log-storage fault and stress validation |
| PR-054 Status & Diagnostics | Implemented | Read-only `status`, `events`, and `trace` remain responsive at full sessions with clean exit zeroing; `trace --include-direct` verifies authorization, timed direct suspension for sampling, and automatic restore on expiry or disconnect | — |
| PR-055 Runtime Metrics | Implemented | Per-process call outcomes, undeliverable counts, recoveries, and TP errors verified under concurrency | Long-duration runtime overhead evaluation |
| PR-056 Status & Readiness | Implemented | Control-connection state, symmetric per-method and per-subscribed-event route inspection (Rust/C99/C++17), partial-degradation isolation, and millisecond-scale notifications under link toggles and domain pause/resume with saturated application and subscription callback pools verified | — |

### 3.7 Quality Targets and Acceptance

| Requirement | Status | Current Status & Tested Scope | Remaining Work |
| --- | --- | --- | --- |
| PR-057 Performance Benchmarking | Partial | [Automated IPC regression checks](validation/performance.md#ipc-regression) active; Linux `x86_64` and ARM64 [local IPC](validation/performance.md#1-local-ipc-baseline), [cross-node network baselines](validation/performance.md#2-cross-node-network-baseline), and [physical dual-node tiers](validation/performance.md#physical-dual-node-tiers) completed (ARM64 local direct leads vSomeIP 3.8.0 across all 6 tiers; 64 KiB UDP 4/16/32 zero-drop) | `v0.4.0` cross-node re-runs and target ECU final `Q01` qualification |
| PR-058 Capacity Measurement | Partial | Capacity rejections and recovery swept across applications, services, calls, and TP; [physical dual-node 16-subscriber events](validation/performance.md#physical-dual-node-tiers) pass 50 Hz baseline and 200 Hz recovery, and ARM64 [100 Hz SDK reception](validation/performance.md#arm64-100hz-reception) passes 10/10 consecutive rounds with zero drops | Combined target workload and final `Q02` numbers |
| PR-059 Standard Overload Behavior | Implemented | Guaranteed SD reply reservation, send-gated Session/Reboot advance, and overload `E_NOT_READY` recovery verified | — |
| PR-060 Mixed Workload Measurement | Partial | 300 s local mixed stress, multi-stream TP + multi-target events, and 6-hour physical dual-node mixed soak passed | `v0.4.0` re-run and target hardware qualification |
| PR-061 Long-Term Stability | Partial | [6-hour physical soak](validation/performance.md#six-hour-physical-soak) passed (78 app restarts/direction, 19 forward daemon restarts, flattening RSS, clean exit zeroing) | `v0.4.0` re-run, >8 h soak, continuous single-app run, and target ECU `Q03` |
| PR-062 Interface Unavailability | Implemented | Controlled injection and Linux virtual interface link-down notify applications within milliseconds even under saturated subscription callbacks | Real physical NIC and target ECU 200 ms qualification |
| PR-063 Interop & TC8 | Partial | Bidirectional vSomeIP 3.8.0 (with 2 patches) functional and crash recovery, TC8 §5.1.5 Server (93 cases) and §5.1.6 ETS (137 cases including E2E, see [TC8 Validation](validation/tc8.md)), and independent Python + OpenSSL IPv6 TLS/DTLS + E2E (`P04`/`P04m`/`P07m`) interop with Rust and C99 applications passed | `v0.4.0` external-peer re-runs, commercial AUTOSAR CP/AP stack interop, and target ECU qualification |
| PR-064 Standard Type Serialization | Partial | `someipx-gen` Rust, C99, and zero-dependency C++17 RAII codecs pass 3-way valid/malformed differential property tests and live cross-language ASAN+UBSAN roundtrips; all 12 E2E profiles pass standard vectors, dual-daemon, ETS, and [physical dual-node](validation/local.md#physical-dual-node-validation) protected traffic and tamper recovery | Commercial CP/AP peer interop and target ECU qualification (see [E2E scope](standards.md#4-e2e-protection-scope)) |
| PR-065 Standards Traceability | Implemented | Code comments cite AUTOSAR clauses; `standards.md` tracks review scope and deviations | Expand alongside future protocol additions |

Detailed validation procedures and measurement data live in [Local Regression](validation/local.md), [Performance & Capacity](validation/performance.md), [vSomeIP Interoperability](validation/interop.md), and [TC8 Testing](validation/tc8.md).

---

## 4. Remaining Work

### 4.1 Phase 2 Target Platforms

1. **Windows**: Daemon named-pipe local IPC, destination-address metadata, DTLS backend, port/credential binding, and native Rust/C99/C++17 application verification.
2. **QNX (Tier 3)**: Build with vendor SDP and verify NIC enumeration, destination metadata, UDP/TCP/multicast, security, and shutdown on target hardware.
3. **Android Automotive (`target_os = "android"`)**: Android platform conditional compilation and abstraction layer are ready; cross-compilation with Android NDK and on-device verification remain open.
4. **Linux/macOS & constrained `aarch64` deployment**: End-to-end installation, core traffic, resource footprint, and exit qualification.

### 4.2 Expanded Validation Scope

1. **`v0.4.0` cross-node and external-peer re-validation**: Re-run Linux ARM64 ↔ `x86_64` physical dual-node validation (functional, E2E, security, performance tiers, and 6-hour soak), bidirectional vSomeIP 3.8.0 interoperability, TC8 §5.1.5 Server, and the 137-case alternate-IP TC8 §5.1.6 ETS run on `v0.4.0` (the 135-case local ETS suite already runs in `scripts/test.sh` on `v0.4.0`).
2. **Multi-NIC / VLAN / IPv6 physical networks**: Real multi-NIC 802.1Q VLAN isolation, IP changes, and repeated link toggles.
3. **High-concurrency TP & complex races**: Evaluate multi-session same-source bursts, extend 100 Hz × 16 × 64 KiB reception validation on Linux ARM64 from 3 s bursts to sustained duration runs, and expand secure multi-group unsubscribe + Field initial-value races.
4. **Sustained fuzzing & physical-NIC flood resilience**: Extend the 10 zero-crash `cargo-fuzz` targets and local adversarial flood suite into multi-hour corpus campaigns and multi-hour physical-NIC fault observation.
5. **Commercial peer & target ECU qualification**: Verify E2E/wire interoperability against commercial AUTOSAR CP/AP stacks and complete final `Q01`–`Q04` and conformance qualification on target ECUs.

### 4.3 External Inputs Pending Confirmation

1. Target ECU hardware, network topology, and benchmark baselines (to finalize `Q01`–`Q03` thresholds and the 200 ms `Q04` measurement boundaries).
2. Target ECU E2E configs, service definitions, and peer toolchain versions.

---

## 5. Known Limitations

- Windows daemon local IPC is unimplemented; QNX has only partial Unix code reuse.
- Interface-loss latency is measured on controlled injection and Linux virtual interfaces (excluding physical link-down and OS driver delay); the 200 ms target awaits physical ECU verification.
- Local rotating logs overwrite oldest files at the configured file-count ceiling; remote UDP logging is best-effort.
- Linux-specific socket options (`SO_PRIORITY` and `TCP_USER_TIMEOUT`) return `Unsupported` on non-Linux hosts such as macOS.
- Physical hardware HSM tokens await target ECU qualification (software PKCS#11 end-to-end verification is documented in [Local Regression](validation/local.md)).
- Capabilities outside stack scope (such as ARXML import, `ara::com` Proxy/Skeleton codegen, dynamic runtime config reload, and declarative out-of-process IAM policy files) are bounded in [requirements.md Section 1.5](requirements.md#15-product-positioning-and-scope-boundaries).
