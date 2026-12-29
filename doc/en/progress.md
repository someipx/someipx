# Implementation Progress & Requirement Status

English | [简体中文](../progress.md)

This document tracks the implementation status, validated scope, and remaining work for all 64 product requirements. See [requirements.md](requirements.md) for definitions, [design.md](design.md) for architecture, and [standards.md](standards.md) for standards review scope.

## 1. Current Summary

The core daemon-centric and local-direct communication stack is implemented and validated:

- Resident daemon (`someipxd`) runs stably with local IPC;
- Rust and C99 applications attach independently for SOME/IP-SD discovery, events, RR/FF methods, and Field getter/setter/notifier operations;
- Supports UDP, TCP, transparent SOME/IP-TP segmentation/reassembly, and TLS/DTLS secure channels;
- Ships `someipx-gen` (`.sidl` + `profiles.toml`) for cross-language Rust, C99, and zero-dependency C++17 RAII (`--cpp-header`, `-std=c++17 -fno-exceptions -fno-rtti` safe) standard-type serialization;
- Validated across local loopback, cross-VM regressions, bidirectional vSomeIP 3.8.0 interoperability, TC8 §5.1.5 Server and §5.1.6 ETS suites, plus a 6-hour physical dual-host Gigabit soak (Linux ARM64 ↔ Linux `x86_64`) with fault injection and restarts.

The main CI and macOS regression run independently. [Manual releases](validation/local.md#publishing-the-sdk-with-github-actions) publish Linux x86-64 and ARM64 first and add the macOS ARM64 archive to the same release after verification.

The [local regression](validation/local.md) synchronizes the initial Offer in the ETS wrap fixture and the first notification in the direct event test.

### 1.1 Known Limits and Open Items

**Local direct transport & daemon restart.** Local regressions verify online grants, centralized fallback, disconnect revocation, re-grant, symmetric `method_path` / `event_path` route inspection, multi-provider Method exclusive ownership races and late deferred-reply isolation across daemon restarts, single-provider simultaneous fan-out across local direct, local centralized, and remote UDP/TCP subscribers (including E2E `P04` and UDP SOME/IP-TP) with cross-process revocation, and `Authorizer` / `authorize_direct` policy tightening plus varied recovery orders (`tests/integration/lifecycle_closure.py`). Linux `x86_64` and `ARM64` completed the [local IPC baseline](validation/performance.md#1-local-ipc-baseline); target automotive ECU lifecycle qualification belongs to Phase 2.

1. **Cross-platform deployment**: Validated primarily on macOS and Linux (`x86_64`/`aarch64`); Windows local IPC, QNX, and target automotive ECU qualification belong to Phase 2.
2. **Standard data types & E2E**: `someipx-gen` Rust, C99, and C++17 RAII codecs pass 3-way valid + malformed byte-stream differential property testing (`crates/codegen/tests/differential_fuzz.rs`) and live daemon cross-language roundtrips under ASAN+UBSAN (`examples/cpp_typed_codec_probe.cpp`); an independent Python/OpenSSL peer verifies bidirectional IPv6 `[::1]` TLS/DTLS + E2E (`P04`/`P04m`/`P07m`) RR and Event interop, invalid-certificate rejection, and tamper recovery (`tests/integration/ipv6_secure_e2e_interop.py`); full 65,537-message unicast SD Session ID wrap passes locally; commercial CP/AP stack interop and target ECU qualification remain pending (`PR-063`, `PR-064`).
3. **Long-duration & target ECU benchmarks**: Linux ARM64 local direct (6 points) and [cross-host network baselines](validation/performance.md#2-cross-host-network-baseline) meet the current `Q01` reference baseline (local small-packet P50 78–87 µs, 11,000+ calls/s; 64 KiB 4,600+ calls/s; provider RSS 15–16 MiB), pending final target ECU qualification. Physical GbE passed the 6-hour soak and 16-subscriber 64 KiB event tiers (zero drops at 50 Hz both ways; ARM64 node 100 Hz send zero drops, [100 Hz SDK reception](validation/performance.md#arm64-100hz-reception) passed 10/10 consecutive 3 s rounds at 4800/4800 with zero drops), and 4/16/32 concurrent 64 KiB UDP echo passed with zero drops under sufficient receive buffers and flow warmup. >8 h soak and target ECU `Q01`–`Q03` remain open.

## 2. Status Definitions

| Status | Meaning |
| --- | --- |
| **Implemented** | Core code paths complete; unit tests and local integration suites pass |
| **Partial** | Core scenarios work; additional features, platform support, or target qualification remain |
| **Not Implemented** | Business logic not yet written or interface types only |

"Implemented" reflects coverage by the current test suite and does not imply final qualification on every physical ECU target.

## 3. Requirement Status Overview

Of 64 requirements: **56 Implemented**, **8 Partial**, **0 Not Implemented**.

### 3.1 Runtime Environment, Attachment, and Configuration

| Requirement | Status | Current Status & Tested Scope | Remaining Work |
| --- | --- | --- | --- |
| PR-001 Phase 2 Target Platform Support | Partial | macOS & Linux local regressions pass; cross-built packages ran bidirectionally on [physical Linux ARM64 & x86_64](validation/local.md#physical-dual-host-validation); Windows GNU links C SDK & binaries ([cross-packaging](validation/local.md#cross-target-packaging-from-macos)); Android platform-layer conditional compilation alignment (`SO_PEERCRED`, `/proc` instance token, `SO_BINDTODEVICE`, `IP(V6)_MULTICAST_ALL`, `SO_PRIORITY`, `TCP_USER_TIMEOUT`, `AF_NETLINK`, and `@abstract` `sd_notify`) is complete and awaits Android target-environment verification | Windows local IPC backend, QNX vendor SDP build, Android target-environment verification, and automotive ECU link/resource qualification |
| PR-002 Independent Application Attachment | Implemented | Multi-app RR/FF, Event, and Field isolation verified locally | Complex physical multi-topology tests |
| PR-003 SDK Delivery and Documentation | Implemented | Rust/C SDK, C99 & zero-dependency C++17 RAII (`someipx.hpp`) headers, relocatable CMake (`someipxConfig.cmake` / `someipxConfigVersion.cmake` exporting `someipx::sdk_c` and `someipx::sdk_c_static`) and `pkg-config` (`someipx.pc`) descriptors, examples, and bilingual manual complete; Linux packages run on target hosts; package checks, extracted CMake/`pkg-config` build-and-run checks, and C/C++ ASAN/UBSAN checks pass ([package validation](validation/local.md#23-c-sdk-and-package-validation)) | Windows target execution |
| PR-004 Independent Configuration Composition | Implemented | Order-independent merge and conflict pinpointing tested | Additional endpoint failure combinations |
| PR-005 Configuration Validation | Implemented | Provider/consumer validation, eventgroup derivation, dynamic SD endpoints, reserved IDs, socket buffers, `tcp_keepalive`, `multicast_ttl`, `cyclic_offer_ms = 0` (requiring `ttl_seconds = 0xFFFFFF`), domain/service/member `tp_separation_time_us` (rejected on pure TCP/TLS), and deployment-only `[runtime]` limits tested | Remaining special-value edge combinations |
| PR-006 Effective Configuration Query | Implemented | `someipxctl config check` prints merged ports, eventgroups, timing (including `cyclic_offer_ms = 0`), socket buffers, `tcp_keepalive`, `multicast_ttl`, domain/service/member `tp_separation_time_us`, `[runtime]` limits, and warnings offline | Additional default/special combinations |
| PR-007 Runtime Application Attachment | Implemented | Dynamic attach and conflict rejection without impacting active apps tested | Interleaved attach + port reservation failures |
| PR-008 Multi-App Collaboration | Implemented | Multi-app cooperative providing, all-or-nothing readiness, and exit withdrawal tested | Physical multi-node collaboration |
| PR-009 Service Operation Ownership | Implemented | Ownership tracking, duplicate requests/releases, and failure isolation tested | Additional partial-failure scenarios |
| PR-010 Exclusive Method Registration | Implemented | Daemon enforces exclusive Method ownership within active sessions and across daemon restarts; `crates/daemon/src/internal_tests/lifecycle_closure_tests.rs` and `tests/integration/lifecycle_closure.py` verify multi-provider races after `SIGKILL` daemon restart for `(domain, service_id, instance_id, major, method_id)` (single winner, deterministic `Conflict` / fail-closed `Offline` for losers without corrupting sibling capabilities, pre-restart token/grant invalidation, and strict isolation of late pre-restart deferred replies) | Complex physical multi-ECU topologies |
| PR-011 Exit, Control Loss & Local Direct | Implemented | Verified direct `socketpair` grants, centralized fallback, control-loss revocation, standalone FF, single-provider simultaneous hybrid fan-out across local direct, local centralized, and dynamically discovered remote SOME/IP-SD UDP & TCP subscribers (including E2E `P04` and multi-segment UDP SOME/IP-TP with exact-once delivery), concurrent cross-process `unsubscribe` / `revoke_direct_grants` / `SIGKILL` / daemon-restart recovery, and post-exit `someipxctl status` return to zero (`tests/integration/lifecycle_closure.py`); Linux `x86_64` and `ARM64` benchmarked local direct and centralized paths | Windows/QNX direct backend & target ECU qualification |
| PR-012 Startup, Shutdown & Lifecycle | Implemented | Verified concurrent close, post-timeout worker exit, serial callback drain, C/C++17 SDK shutdown & concurrent token-release guards, embedded `DaemonBuilder` (with `watchdog_interval` and `DaemonHandle::core_ready()`) + `NOTIFY_SOCKET` (`sd_notify` `READY=1`/`STOPPING=1` and `CoreHealth`-coupled `WATCHDOG=1` that stops immediately on task failure or stale reactor heartbeat), fail-closed SDK reconciliation when a restarted daemon tightens `Authorizer` policies (`authorize_direct`, `Provide`, `RegisterMethod`), provider-first / consumer-first / concurrent / daemon-only restart orders (preserving Field cached values and accessors), fresh application attachment after offline exit, and runtime config conflict rejection (`tests/integration/lifecycle_closure.py`) | Target ECU lifecycle qualification |

### 3.2 Discovery, Events, and Subscriptions

| Requirement | Status | Current Status & Tested Scope | Remaining Work |
| --- | --- | --- | --- |
| PR-013 Offer & Withdraw | Implemented | Offer/StopOffer, all-or-nothing trigger, and withdrawal isolation tested locally & in interop | Complex physical network interleavings |
| PR-014 Discovery & Version Matching | Implemented | Exact/wildcard queries, minor filtering, multi-major coexistence, and cache limits tested | Multi-domain physical networks |
| PR-015 TTL & Availability | Implemented | Discovery, renewal, TTL expiry, and notification order verified with controlled clocks & dual hosts | Additional TTL + reboot interleavings |
| PR-016 Discovery Timing | Implemented | Initial Wait, repetition intervals, Main Phase half-cycle unicast/multicast, `cyclic_offer_ms = 0` silent Main Phase (`PRS_SOMEIPSD_00421` / `00422` / `00356`, zero periodic multicast after repetitions, unicast Find replies, finite-TTL rejection), and asymmetric test ports tested | Additional random timing / physical link mixes |
| PR-018 Peer Reboot & Recovery | Implemented | Session/Reboot detection, route cleanup, Find halt, and resubscription tested | More reboot + in-flight call races |
| PR-019 Static Configuration | Implemented | Static RR/FF/Field and SD-coexistence override tested | Complex mixed physical setups |
| PR-020 Events & Eventgroups | Implemented | Single/multi-group mapping, 17-group concurrent multicast, and resubscribe verified against independent peer | Multi-group mixed transport setups |
| PR-021 Subscription States | Implemented | ACK/NACK checks, 1,024-peer cap protection, overflow rejection, and retries tested (see [deviations](standards.md#intentional-deviations)) | Multi-group + TLS/DTLS concurrency |
| PR-022 Renewal & Retries | Implemented | Retry counts, ACK exhaustion, late ACK recovery, and mixed-transport readiness wait tested | Long-run physical link fault combos |
| PR-023 Unsubscribe & Shared Subs | Implemented | Ref-counted shared subscriptions, last-exit StopSubscribe, and resubscribe isolation tested | Concurrent multi-group secure unsubscribes |
| PR-024 Subscription Transports & Endpoints | Implemented | Source/allowlist validation, fixed-multicast exception, IPv4/IPv6 multicast, and link-local addresses tested | Multi-group pressure scenarios |
| PR-025 Publish & Fan-Out | Implemented | Queue-full admission, re-offer isolation, mixed delivery ordering, token binding, collaborative gating, and round-robin fairness tested | Cross-domain mixed stress |
| PR-026 Notification Semantics | Implemented | Source/ID filtering, Notification Session IDs, and partial TP counters tested | Additional fault edge cases |

### 3.3 Method Calls

| Requirement | Status | Current Status & Tested Scope | Remaining Work |
| --- | --- | --- | --- |
| PR-027 Request-Response Calls | Implemented | Local & cross-host RR, out-of-order replies, deferred replies, and zero-redundant-ACK proxy replies tested | Remaining error edge cases |
| PR-028 Fire-and-Forget Calls | Implemented | Zero wire replies, local queue rejections, and send-status separation tested | Network send fault injection |
| PR-029 Request Correlation | Implemented | `client_id_prefix`, ID allocation/cooldown, and premature/reused reply isolation tested | Extended wrap loops across all transports |
| PR-030 Timeouts & Cancellation | Implemented | Early-deadline wakeup, cancel, late replies, disconnect, post-connect and post-writable-wait deadline enforcement before outbound UDP transmission (blocking expired RR and FF packets without closing the shared association), E2E timeout status, and dropped-future token drain tested | Full cross-transport matrix |
| PR-031 Method Errors | Implemented | Explicit `Response` vs. `Error` in Rust/C, reserved-code rejection, and owner-exit handling tested | Remaining return-code combinations |

### 3.4 Fields

| Requirement | Status | Current Status & Tested Scope | Remaining Work |
| --- | --- | --- | --- |
| PR-032 Field Combinations | Implemented | All valid Getter/Setter/Notifier combinations and reserved-ID rejections tested | Exhaustive network matrix |
| PR-033 Field Current Value | Implemented | Cache reads, pause/resume preservation, and unregister release tested | High-concurrency cross-process races |
| PR-034 Getter & Setter | Implemented | Serialized Setters, value clamping, and Getter readback tested | Complex secure-channel combinations |
| PR-035 Field Initial Values | Implemented | Post-ACK unicast initial value, cache-full protection/recovery, and no plain-event replay tested | Async write failure + security load |
| PR-036 Field Updates & Notifications | Implemented | Stored-value broadcast, collaborative pause, and recovery initial-value replay tested | Full transport matrix |

### 3.5 Protocol and Transport

| Requirement | Status | Current Status & Tested Scope | Remaining Work |
| --- | --- | --- | --- |
| PR-037 Standard Message Handling | Implemented | Header, length, version, and error combinations pass unit & peer tests | Additional message edge combos |
| PR-038 UDP Message Boundaries | Implemented | Multi-message datagrams, 1,400 B direct limit, and malformed isolation tested | Additional cross-transport edge cases |
| PR-039 TCP Communication | Implemented | Client connection reuse, keep-open on StopOffer, stream framing, and domain `tcp_keepalive` (including Linux ARM64 kernel `getsockopt(TCP_USER_TIMEOUT) == 5000` ms readback and live `someipxd` accepted-socket keepalive timer via `ss -tio`) tested | Physical link-drop timing and additional stream sync edge cases |
| PR-040 Service Instance Endpoints | Implemented | Shared endpoints across services, multi-instance port isolation, and teardown tested | Physical multi-NIC & VLAN hardware |
| PR-041 IP Config & Communication | Implemented | IPv4/IPv6 unicast/multicast, domain `multicast_ttl` (`IP_MULTICAST_TTL` / `IPV6_MULTICAST_HOPS`), interface binding, and route updates pass locally & cross-VM; Linux non-`lo` `SO_BINDTODEVICE` + disabled `IP(V6)_MULTICAST_ALL` verified on ARM64 (6.18) & x86_64 (6.6) with 802.1Q VLAN isolation; per-domain socket buffers, UDP/DTLS buffer readback, limit warnings and Linux socket drop counters implemented ([local validation](validation/local.md#business-socket-buffers)) | Multi-NIC/VLAN ECU switching, Phase 2 OSes, explicit buffer checks on other targets |
| PR-042 Network Up & Down | Implemented | Route event monitoring, per-domain offline/recovery, and loss notifications tested | Physical cable pull end-to-end tests |
| PR-043 Large Message Transport | Implemented | Automatic SOME/IP-TP (0 B to hundreds of KiB) and domain/service/member `tp_separation_time_us` pacing (`member > service > domain`, shared-port/association isolation without stalling `0 µs` fast messages) tested; local-receive and offloaded-receive outbound UDP associations now share idle small-packet direct send and Linux `sendmmsg` TP batching (see [local validation](validation/local.md#21-protocol-and-core-runtime-unit-tests) and [physical Linux ARM64 and x86_64 measurements](validation/performance.md#udp-send-mixed)); 6-hour physical soak included 64 KiB UDP TP. [Connected UDP batch reassembly](validation/performance.md#tp-batch) tested on Linux ARM64 in a VM. | Sustained concurrent large transfers and target ECU qualification |
| PR-044 Segment Reassembly | Implemented | Out-of-order, duplicate, missing, and multi-peer parallel reassembly tested (bounded out-of-order is a documented deviation) | Secure + multicast + stress combos |
| PR-045 Reassembly Timeout | Implemented | Per-domain timeout cleanup (including under delivery backpressure) tested locally & in 6-hour soak | Phase 2 target platforms |
| PR-046 Capacity & Resources | Implemented | Verified TP capacity accounting across concurrent peers, batch growth, reordering and expiry. Slice-hold reuse protection, truncated-read release, full-table isolation, deployment-only `[runtime]` limits and per-session anti-noisy-neighbor quotas (`max_session_memory_bytes`, `max_session_pending_calls` isolating overflowing sessions with `ResourceExhausted`, returning strictly to zero on release/disconnect, and rejecting `[runtime]` on app `Attach`), per-`sx_app` 8 MiB C staging budget, and 4-target loopback delivery tested | Multi-peer mixed-load benchmarks |
| PR-047 Phase 1 Byte Stream | Implemented | Byte-stream IPC/API verified across all four communication patterns | Additional transport mixes |
| PR-048 Protocol Validation & Interop | Implemented | Independent peer & offline tests cover SD option bounds, TP overlap, nested payloads, bitfields, and deterministic mutation across all 12 E2E profiles; `crates/runtime/tests/stateful_simulation.rs` and `crates/protocol/tests/sd_stateful_simulation.rs` verify virtual-clock multi-shard `Runtime` and SOME/IP-SD state-machine invariants; all 8 `cargo-fuzz` targets under `fuzz/` (including stateful `runtime_stateful` and `sd_stateful`) ran with coverage-guided libFuzzer + LLVM ASAN with 0 crashes | Sustained multi-hour / CI fuzzing campaigns |

### 3.6 Extensibility, Security, and Diagnostics

| Requirement | Status | Current Status & Tested Scope | Remaining Work |
| --- | --- | --- | --- |
| PR-049 External IAM Hook | Implemented | Unforgeable context propagation and policy contract verified via stub | Target vehicle IAM (outside Phase 1) |
| PR-050 Malformed Input Defense | Implemented | Seeded mutation, 12-profile E2E mutation test, 8-target `cargo-fuzz` + LLVM ASAN (including stateful `runtime_stateful` and `sd_stateful`, 0 crashes), randomized `FastBuildHasher` HashDoS defense, full-table recovery, 300 s invalid-IPC stress, 7-probe C99/C++17 ASAN+UBSAN gate, `tests/integration/adversarial_flood.py` (concurrent high-density out-of-order/overlapping/oversized-offset UDP TP fragment floods, cookie-less/forged-cookie DTLS floods, slow half-open TLS/DTLS handshake storms, and malformed SD/SOME/IP floods alongside live UDP/TCP/TLS/DTLS RR/FF/Event/Field traffic with bounded memory and post-shutdown `someipxctl status` return to zero), and [6-hour physical fault-injection soak](validation/performance.md#six-hour-physical-soak) passed with zero leaks | Sustained multi-hour `cargo-fuzz` campaigns and target ECU stress qualification |
| PR-051 TLS & DTLS | Implemented | Cert/mTLS checks, RFC 6347 stateless DTLS cookie exchange (with spoofed-flood unit test), slow-handshake cancel, weak-cipher exclusion, online cert reload, and live Linux ARM64 SoftHSMv2 + OpenSSL 3.5 `pkcs11-provider` TLS/DTLS mTLS handshake & reload verified; [physical dual-host](validation/local.md#physical-dual-host-validation) verified bidirectional traffic and expired/untrusted/wrong-name rejection | Physical hardware HSM, Phase 2 platforms, third-party TLS/DTLS interop |
| PR-052 Diagnostic Data Protection | Implemented | Snapshot redaction, zero payload/key retention in logs and flight recorder, and log-failure resilience tested | Real full-filesystem recovery re-check |
| PR-053 Logging & Fault Correlation | Partial | Verified unified pluggable logging (default `stderr`, explicit rotating files, Rust/C external callbacks, `[sdk.logging]` on blocking and C SDK connects, dual timestamps, hex protocol IDs, configurable lock-free rate limiting, live level control), zero-disk-I/O flight recorder (`someipxctl events`), centralized call correlation (including inbound/outbound `peer`/`cli`/`ses` and updated `call_reason` mapping), and redacted security-reload stage errors, local direct-channel, inbound connection-cap, non-TP byte-budget, multicast decode/receiver-task, SD invalid-option/retry-exhaustion, admin/observer denial, SDK background-disconnect, and hot-path rate-limited fault logging | Target-ECU measurement and log-storage stress qualification |
| PR-054 Status & Diagnostics | Implemented | Read-only `status`, `events`, and `trace` stay responsive at 128 full sessions; clean zeroing on exit; `someipxctl trace ... --include-direct` verified across `AdminPolicy` authorization (including reserved slots), temporary local method-direct suspension/revocation into `local` stage stats, RAII auto-restore to `DirectOnline` on expiry or abrupt disconnect, and Flight Recorder logging | Target-platform concurrency qualification |
| PR-055 Runtime Metrics | Implemented | Per-process call outcomes, undeliverable counts, recoveries, and TP errors verified | Target workload & soak overhead |
| PR-056 Status & Readiness | Implemented | Verified UDP receiver registration failure, readiness after retry and registration timeout. Centralized control-connection state (`control_state`), symmetric per-method and per-subscribed-event route inspection (`Application::method_path` / `Application::event_path`, C99 `sx_app_method_path` / `sx_app_event_path`, C++17 `ServiceToken::method_path` / `ServiceToken::event_path` reporting `Centralized`, `DirectOnline`, or `Unavailable` with `UnavailableReason`), partial degradation, log/callback isolation, and physical/virtual interface down/up + domain pause/resume interleaved with saturated single-worker business and subscription callback pools (`crates/daemon/src/host_latency_test.rs`, `tests/integration/lifecycle_closure.py`) all verified with millisecond-scale notifications and zero deadlock | Target ECU physical link qualification |

### 3.7 Quality Targets and Acceptance

| Requirement | Status | Current Status & Tested Scope | Remaining Work |
| --- | --- | --- | --- |
| PR-057 Performance Benchmarking | Partial | [Automated IPC regression checks](validation/performance.md#ipc-regression) cover paired PR builds and local ARM64 Q01 thresholds. Linux `x86_64` & `ARM64` [local IPC](validation/performance.md#1-local-ipc-baseline), [cross-host baselines](validation/performance.md#2-cross-host-network-baseline), and [domain-sharded multi-domain benchmarks](validation/performance.md#14-multi-domain-centralized-domain-sharding-comparison) completed (ARM64 local direct leads vSomeIP 3.8.0 across all 6 tiers; 4-domain 8-client `--workers 4` eliminates runtime lock contention to `0` across `x86_64`, `ARM64`, and physical Gigabit Ethernet while lifting `x86_64` multi-domain RR throughput by 36.9%–39.4%; 64 KiB UDP 4/16/32 and [large-UDP tiers](validation/performance.md#physical-dual-host-tiers) zero-drop) | Target automotive ECU qualification (`Q01`–`Q03`) |
| PR-058 Capacity Measurement | Partial | Capacity rejections and recovery swept across apps, services, calls, and TP; [16-subscriber events](validation/performance.md#physical-dual-host-tiers) pass 50 Hz baseline and 200 Hz recovery (ARM64 100 Hz send 4800/4800, [100 Hz SDK reception](validation/performance.md#arm64-100hz-reception) passed 10/10 consecutive 3 s rounds at 4800/4800 with zero drops). Added [concurrent 64 B RR measurements](validation/performance.md#udp-send-mixed) during 100 Hz delivery. | Combined target workload & final `Q02` numbers |
| PR-059 Standard Overload Behavior | Implemented | Guaranteed SD reply reservation, send-gated Session/Reboot advance, and overload `E_NOT_READY` recovery tested | Additional overload combinations |
| PR-060 Mixed Workload Measurement | Partial | 300 s local mixed stress, 8-way TP + 4-target events, and 6-hour physical mixed soak passed | Target hardware qualification |
| PR-061 Long-Term Stability | Partial | [6-hour physical soak](validation/performance.md#six-hour-physical-soak) passed (78 app restarts/direction, 19 forward daemon restarts, flattening RSS, clean zeroing) | >8 h / multi-day soak, continuous single-app run, target ECU `Q03` |
| PR-062 Interface Unavailability | Implemented | Controlled injection & Linux veth link-down notify apps within milliseconds even under saturated subscription callbacks | Real physical NIC & ECU 200 ms qualification |
| PR-063 Interop & TC8 | Partial | vSomeIP 3.8.0 (with 2 patches) bidirectional functional + crash recovery passed; TC8 §5.1.5 Server (93) and §5.1.6 ETS (137, including E2E) passed ([TC8 Validation](validation/tc8.md)); `tests/integration/ipv6_secure_e2e_interop.py` verifies an independent Python + OpenSSL peer (zero `someipx` code dependencies) over IPv6 `[::1]` TLS and DTLS combined with standard E2E Profile `P04` (including 8-byte SOME/IP header prefix protection) and method-specific `P04m`/`P07m`, covering bidirectional RR & Event (including multi-segment SOME/IP-TP over IPv6 DTLS) interop with both Rust and C99 applications, untrusted-CA/SAN-mismatch certificate rejection, and E2E payload/header tamper and sequence-jump recovery | Commercial AUTOSAR CP/AP stack interop and target automotive ECU qualification |
| PR-064 Standard Type Serialization | Partial | `someipx-gen` Rust, C99, and zero-dependency C++17 RAII (`--cpp-header`, `-std=c++17 -fno-exceptions -fno-rtti` safe) codecs verified across wire layout, C/C++ heap leak counters, ETS types, `examples/cpp_typed_codec_probe.cpp` live daemon cross-language (`Rust`/`C99`/`C++17`) roundtrips under ASAN+UBSAN, and `crates/codegen/tests/differential_fuzz.rs` 3-way `Rust == C99 == C++17` valid + malformed byte-stream differential property testing; all 12 E2E profiles pass vectors, dual-daemon, ETS, and [physical dual-host](validation/local.md#physical-dual-host-validation) | CP/AP peer E2E/wire interop & target automotive ECU qualification (see [E2E scope](standards.md#4-e2e-protection-scope)) |
| PR-065 Standards Traceability | Implemented | Code comments cite AUTOSAR clauses; `standards.md` tracks review scope and deviations | Expand alongside future protocol additions |

Detailed validation procedures and scopes live in [Local Regression](validation/local.md), [Performance & Capacity](validation/performance.md), [vSomeIP Interoperability](validation/interop.md), and [TC8 Testing](validation/tc8.md).

---

## 4. Remaining Work

### 4.1 Phase 2 Target Platforms
1. **Windows**: Named-pipe local IPC, destination-address metadata, DTLS backend, daemon port/credential binding, and native Rust/C app validation.
2. **QNX (Tier 3)**: Build with vendor SDP and verify NIC enumeration, destination metadata, UDP/TCP/multicast, security, and shutdown on target hardware.
3. **Android Automotive (`target_os = "android"`)**: Platform-layer conditional compilation alignment is complete; cross-compilation with Android NDK and on-device verification remain open.
4. **Linux/macOS & constrained `aarch64` deployment**: End-to-end target deployment, resource footprint, and exit qualification.

### 4.2 Expanded Validation Scope
1. **Physical dual-host topologies**: Expand beyond the Linux ARM64 ↔ `x86_64` test bench ([dual-host results](validation/local.md#physical-dual-host-validation)) to automotive ECUs.
2. **Multi-NIC / VLAN / IPv6 physical networks**: Real multi-NIC VLAN isolation, IP changes, and repeated link toggles.
3. **High-concurrency TP & complex races**: Evaluate multi-session same-source bursts, extend 100 Hz × 16 × 64 KiB validation on the four-core Cortex-A72 beyond the verified 10/10 zero-loss 3 s bursts to sustained long-duration runs, and expand secure multi-group unsubscribe + Field initial-value races.
4. **Malformed input (Fuzz)**: `tests/integration/adversarial_flood.py` covers concurrent high-density UDP TP fragment floods, TLS/DTLS slow-handshake and forged-cookie storms, and malformed SD/SOME/IP floods alongside live traffic across all four transports; all 8 `cargo-fuzz` targets under `fuzz/` (including virtual-clock stateful `runtime_stateful` and `sd_stateful`) completed coverage-guided + ASAN campaigns with zero crashes, while sustained multi-hour corpus campaigns and multi-hour physical-NIC flood runs remain open.
5. **E2E & real ECU qualification**: CP/AP wire interop and final `Q01`–`Q03` qualification on target ECUs.

### 4.3 External Inputs Pending Confirmation
1. Target ECU hardware, topology, and benchmark baselines (to finalize `Q01`–`Q03` and the 200 ms `Q04` boundaries).
2. Target ECU E2E configs, service definitions, and peer toolchain versions.

<a id="core-migration"></a>
### 4.4 Protocol core migration handoff

**Start with Stage 3 only.** Stages 0–2 passed independent architectural review. The connection replacement and pending write findings are closed. Start from the repository state containing this handoff. Record `git rev-parse HEAD` and check `git status --short` before editing. The earlier revision `0a33f60` is the SD comparison baseline.

Read [AGENTS.md](../../AGENTS.md), the [product boundary](requirements.md#15-product-positioning-and-scope-boundaries), the [ownership model](design.md#protocol-core) and the [stage checks](validation/local.md#core-checks).

#### Stage 3 scope and delivery

1. Cover PR-008 through PR-012, PR-020 through PR-026 and PR-032 through PR-036. Trace provider eligibility and generation changes in [registry](../../crates/runtime/src/registry.rs) and [service state](../../crates/runtime/src/service_state.rs). Extract the decisions governing availability, Offer, StopOffer and token revocation first.
2. Follow `subscription_intents`, `field_initial_values` and the [event bridge](../../crates/daemon/src/event_bridge.rs) through shared Eventgroup references, initial delivery and Field cache commits. Keep I/O and resource ownership in the runtime and drivers. Preserve generation checks, pending write cancellation and isolation of unrelated services.
3. Run the [Stage 3 cases and delivery checks](validation/local.md#core-stage-checks). Update both languages, report the changed ownership, removed entry points, reproducible cases and outstanding checks, then stop for independent review. Stage 4 starts after Stage 3 passes review.

#### Completed in the first round

- Stage 0 established a [repeatable SD comparison](../../scripts/verify-sd-baseline.py). See [local results and limits](validation/local.md#core-first-results).
- Stage 1 introduced [shared simulation primitives](../../crates/sim/src/lib.rs) for tests and fuzzing, and [protocol time and identities](../../crates/protocol/src/lib.rs). [Runtime](../../crates/runtime/tests/stateful_simulation.rs) and [SD](../../crates/protocol/tests/sd_stateful_simulation.rs) share seed replay and retain independent assertions.
- Stage 2 moved SD decisions into [SdMachine](../../crates/protocol/src/sd/mod.rs). [DiscoveryDriver](../../crates/transport/src/discovery.rs) owns socket I/O. The daemon synchronizes snapshots and enforces association lifetimes. Simulation and [SD fuzzing](../../fuzz/fuzz_targets/sd_stateful.rs) use the same machine. The old engine, simulated backend and duplicate wire timers were removed.
- Physical Linux ARM64 and x86_64 node tests, embedded ECU testing and multi-hour runs of the migrated implementation remain open.

#### Later stages

- **Stage 4, calls and direct transport.** Align terminal decisions across `remove_call` in [routing](../../crates/runtime/src/routing.rs), `response_mismatch` in [outbound](../../crates/daemon/src/outbound.rs), [SDK calls](../../crates/sdk-rs/src/methods.rs) and [direct replies](../../crates/sdk-rs/src/direct/calls.rs). Separate endpoint operations from the [direct coordinator](../../crates/runtime/src/direct.rs). Preserve resource ownership in the proxy, IPC and SDK. Cover PR-027 through PR-031 and PR-064.
- **Stage 5, combined simulation.** Connect multi-node SD, routing, subscriptions, Fields, calls and real TP reassembly. Add fault injection, minimal failing sequences and bounded concurrency models. Turn model counterexamples into implementation regressions.
- **Stage 6, resources.** Trace acquisition, transfer, release and recovery from rejection for registry, calls and results, followed by publications, Fields, TP, SD and direct grants. Reconcile PR-046 and PR-059 charges. Measure the count and byte cost of distinct keys in a long-lived `Writer.superseded` and check reclamation on exit against the [first-round measurement](validation/local.md#core-first-results). Use internal inspection for deployment sizing first. New public CLI, configuration or preallocation policies require separate requirements and acceptance criteria.
- **Stage 7, execution.** Measure same-thread execution, cross-thread waits and timer lag before changing [shards](../../crates/runtime/src/shard.rs), [execution](../../crates/daemon/src/execution.rs), [IPC dispatch](../../crates/daemon/src/ipc_session.rs) and [cross-shard disconnect](../../crates/runtime/src/lib.rs). Verify admission closure and cleanup acknowledgements, then migrate all writers and snapshot reads. Evaluate route caching last. Removing locks or reducing lock counts alone cannot establish success.
- **Stage 8, system validation.** Repeat package, external peer and ECU checks using [local validation](validation/local.md), [interoperability](validation/interop.md), [TC8](validation/tc8.md) and [performance](validation/performance.md). List unavailable environments under §4.1–4.3. Platform ports remain separate work.

---

## 5. Known Limitations

- Windows daemon local IPC is unimplemented; QNX has only partial Unix code reuse.
- Interface-loss latency is verified on controlled injection and Linux virtual interfaces (excluding physical link-down/OS delay); the 200 ms target awaits physical ECU verification.
- Local log retention rotates by file count (oldest overwritten); remote UDP logging is best-effort.
- Linux `SO_PRIORITY` and `TCP_USER_TIMEOUT` return `Unsupported` by design when configured on non-Linux hosts such as macOS. `SO_PRIORITY` kernel marking and readback have been verified on Linux `x86_64` (Kernel 7.2) and Linux ARM64 (Kernel 6.18), and `TCP_USER_TIMEOUT` kernel readback plus live `someipxd` accepted-socket keepalive timers have been verified on Linux ARM64 (Kernel 6.18).
- TLS/DTLS mutual authentication (mTLS), RFC 6347 stateless DTLS cookie exchange (`DTLSv1_listen`), OpenSSL 3 `OSSL_STORE` private-key URI loading, and atomic online certificate/CRL reload (`SIGHUP` and `someipxctl security reload`) are implemented and verified end-to-end on Linux ARM64 (OpenSSL 3.5 + `pkcs11-provider 1.0` + `SoftHSMv2 2.6.1`) via `tests/integration/pkcs11_security.py --require-softhsm`; physical hardware HSM tokens await target ECU qualification.
- No uniform hard ceiling on single message size; practical limits depend on available shared byte budgets.
- `someipx-gen` supports `.sidl`, `profiles.toml`, and overrides (no direct ARXML import); dynamic runtime config reload and declarative out-of-process IAM policy files are not included (in-process `DaemonBuilder`, `Authorizer`, and `authorize_direct` are provided).

Out-of-scope enhancements excluded from the completion count above: dynamic runtime config reload, per-field source explainer, declarative vehicle IAM policy tables, per-service granular metrics, automatic task respawn, and ARXML import.

---

## 6. Maintenance Rules

- Track progress only in `progress.md`, requirements only in `requirements.md`, standards scope/deviations only in `standards.md`, and architecture only in `design.md`.
- Update `requirements.md` and `progress.md` together when requirements change; update only affected rows and remaining work without dumping transient machine logs.
- Replace or delete obsolete docs directly rather than keeping historical copies.
