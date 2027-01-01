# someipx

English | [简体中文](README.zh-CN.md)

someipx is a high-performance automotive Ethernet SOME/IP communication protocol stack and SDK implemented in Rust. It consists of a resident communication daemon (`someipxd`, also embeddable as a Rust library) and application libraries for Rust, C99, and header-only C++17 RAII.

Applications connect to the daemon over lightweight local IPC. The daemon centrally manages host network sockets, the SOME/IP Service Discovery (SOME/IP-SD) state machine, connection multiplexing, SOME/IP-TP segmentation and reassembly, and TLS/DTLS secure channels. Application code stays focused on application logic rather than raw socket handling or wire encoding.

The current release is `v0.4.0`. This release separates the OS-independent protocol state machines into `someipx-protocol`, pins each domain shard to its own reactor thread, and enforces end-to-end resource budgets. Earlier Linux physical dual-host, vSomeIP interoperability, and TC8 Server results were measured on prior releases and have not yet been re-run on `v0.4.0`. Windows daemon local IPC, QNX, hardware HSMs, and target automotive ECU qualification remain outside the verified release scope.

---

## Quick Navigation

- **First time trying someipx?** Follow the [Quick Start Guide](doc/en/user/quickstart.md) to run the daemon, consumer, and provider locally in minutes and observe service discovery and method calls.
- **Integrating the SDK into an existing project?** See [Build & Installation](doc/en/user/README.md#build-and-installation).
- **Writing application code?** Read the [Application API Reference (Rust & C)](doc/en/user/api.md) or [generate Rust, C99, and C++17 codecs from a single `.sidl` schema](doc/en/user/api.md#generating-rust-c99-and-cpp17-codecs-from-one-sidl-schema).
- **Configuring domains, endpoints, and security?** See the [Configuration Reference](doc/en/user/configuration.md) and validate effective settings offline with [`someipxctl config check`](doc/en/user/cli.md#offline-configuration-validation-before-deployment).
- **Local direct transport for methods and events?** See [Local Direct Transport for Methods and Events](doc/en/user/runtime.md#local-direct-transport-for-methods-and-events).
- **Troubleshooting failures or timeouts?** See [Symptom-Based Troubleshooting](doc/en/user/runtime.md#troubleshooting-by-symptom) and the [CLI Diagnostics Reference](doc/en/user/cli.md).

---

## Key Features

- **Service Discovery (SOME/IP-SD)**: Follows AUTOSAR Foundation R24-11 SOME/IP-SD, supporting Offer/Find/StopOffer, TTL management, version matching, peer reboot recovery, and half-cycle multicast optimization.
- **Events & Pub/Sub**: Eventgroup mapping, unicast and multicast subscriptions, ACK/NACK handshakes, renewal, and automatic retries.
- **Rich Communication Patterns**:
  - **Methods**: Request-Response (RR) and Fire-and-Forget (FF) calls with timeouts, cancellation, and late-reply isolation.
  - **Fields**: Any combination of Getter, Setter, and Notifier with server-side current-value caching and initial-value synchronization for new subscribers.
- **Typed Serialization & Code Generation**: `someipx-gen` ([codegen source](crates/codegen/)) reads language-neutral `.sidl` schemas and shared `profiles.toml` wire rules to generate standalone Rust, C99, and zero-dependency header-only C++17 RAII (`--cpp-header`, `-std=c++17 -fno-exceptions -fno-rtti` safe) data-type codecs for cross-language messaging.
- **End-to-End Protection (E2E)**: Configurable per method, event, or field ([E2E configuration](doc/en/user/configuration.md#enabling-end-to-end-protection-for-members)). Both Rust and C99 applications receive the business payload, per-frame check status, and optional continuous reception state-machine status.
- **High-Performance Transport Stack**:
  - UDP and TCP over unicast and multicast with configurable domain-level TCP keepalive / Linux `TCP_USER_TIMEOUT`, multicast hop limit (`multicast_ttl`), and Ethernet QoS (DSCP + Linux `SO_PRIORITY`);
  - **Transparent SOME/IP-TP Segmentation**: Automatic UDP fragmentation, optional inter-segment pacing (`tp_separation_time_us`, `PRS_SOMEIP_00731`), and out-of-order reassembly for large payloads, hiding network MTU details from applications.
- **Automotive Network Security**: TLS over TCP and DTLS over UDP with mandatory certificate/identity/CRL verification, RFC 6347 stateless DTLS Cookie exchange (`DTLSv1_listen`) against spoofed UDP floods, OpenSSL 3 `OSSL_STORE` / PKCS#11 URI key loading, online certificate reload (`SIGHUP` / `someipxctl security reload`), and fail-closed handshakes ([security profiles](doc/en/user/configuration.md#4-security-profiles-security_profiles)).
- **Multi-Application Collaborative Services**: Multiple independent local processes can cooperatively implement different methods and fields of the same service instance, presented externally as a single service provider.
- **Runtime Diagnostics & Logging**: Read-only runtime state snapshots, zero-disk-I/O in-memory protocol flight recorder (`someipxctl events`), native `NOTIFY_SOCKET` (`sd_notify` `READY=1`/`STOPPING=1` and `CoreHealth`-coupled `WATCHDOG=1`) reporting, rotating structured logs, and microsecond-level stage latency sampling (`someipxctl trace`, with optional authorized `--include-direct`).

---

## Using the SDK Package

For Linux x86-64, Linux ARM64 or macOS on Apple silicon, extract the archive, enter the package root, validate the bundled configuration, and follow the [Quick Start](doc/en/user/quickstart.md) to run the provider and consumer. The Windows GNU package can compile and link the SDK, though its daemon does not yet support local IPC.

```sh
bin/someipxctl config check examples/sdk-example.toml
(cd rust && cargo build --locked --offline -p someipx-sdk --example application_provider --example application_consumer)
```

The daemon, CLI diagnostic tool, and code generator are prebuilt under `bin/`. The Rust SDK workspace lives under `rust/`; run Cargo commands from inside `rust/` so Cargo picks up the bundled offline vendor configuration. C/C++ headers, libraries, and relocatable CMake (`lib/cmake/someipx/someipxConfig.cmake`) / `pkg-config` (`lib/pkgconfig/someipx.pc`) descriptors live under `include/` and `lib/`. See [Build & Installation](doc/en/user/README.md#build-and-installation) for full directory layout and integration instructions.

---

<!-- repository-only:start -->
## Building & Testing from Source

A full source build requires the Rust toolchain, a C compiler, OpenSSL 3 development headers/libraries, and `pkg-config`.

```sh
# Build the daemon (someipxd), diagnostic CLI (someipxctl), code generator, and SDK libraries
cargo build --release --locked

# Build bundled Rust examples
cargo build --locked -p someipx-sdk --examples
```

Linux and Windows CI runs independently of macOS. Start [Release](.github/workflows/release.yml) manually to publish the two Linux SDKs. A separate workflow adds the macOS SDK to the same release after verification. See [Publishing the SDK](doc/en/validation/local.md#publishing-the-sdk-with-github-actions) for instructions.

To build a distributable SDK archive locally, run `sh scripts/package.sh` from the repository root; after extracting and self-testing the archive, it prints the output paths under `target/package/`. When only documentation or packaging manifests changed, `sh scripts/package.sh --fast` reuses existing Release artifacts to verify package layout, doc stripping, and archive links quickly. For cross-target packaging, see [Packaging from Source for Another Device](doc/en/user/README.md#packaging-from-source-for-another-device).

- **Local Development & Regression**: Run `sh scripts/test.sh --fast` during iteration (formatting, API/vocabulary checks, Clippy, and doc checks) alongside affected unit tests or integration scripts; use `sh scripts/test.sh --no-release` for a full debug regression without Release LTO; run `sh scripts/test.sh` before committing or in CI for the full suite including Release builds (integration scripts run in parallel by default; set `SOMEIPX_TEST_JOBS=1` to serialize). Linux IPv6 multicast tests require `ip`, `unshare`, and unprivileged user namespaces and run inside an isolated virtual interface without touching host networking.
- **Documentation Checks**: Run `python3 scripts/check-docs.py` to validate documentation links, requirement IDs, and referenced repository paths.

---

<!-- repository-only:end -->

## Architecture & Standards Reference

These documents cover system architecture and protocol conformance; for SDK installation and usage, see the [User Manual](doc/en/user/README.md).

- [System Design](doc/en/design.md): Architecture layers, state machines, local direct transport, multi-application collaboration, and design trade-offs.
- [Standards Conformance](doc/en/standards.md): AUTOSAR protocol baseline, reviewed clauses, TC8 interoperability notes, and intentional deviations.

<!-- repository-only:start -->
## Maintainer & Validation Documentation

The following maintainer and validation documents are maintained in the source repository and are excluded from the SDK delivery package:

- [Product Requirements](doc/en/requirements.md): Acceptance criteria and behavioral definitions for all 64 product requirements.
- [Implementation Progress](doc/en/progress.md): Per-requirement status tracking, known limitations, and remaining work.
- **Validation Reports**:
  - [Local Regression & SDK API Validation](doc/en/validation/local.md)
  - [Performance, Capacity & Endurance Validation](doc/en/validation/performance.md)
  - [vSomeIP Bidirectional Interoperability](doc/en/validation/interop.md)
  - [TC8 §5.1.5 Server Suite](doc/en/validation/tc8.md) and [§5.1.6 ETS Suite](doc/en/validation/tc8.md#running-516-ets-locally)
<!-- repository-only:end -->

---

<!-- repository-only:start -->
## Repository Layout

```
crates/
  wire/           OS-independent SOME/IP & SOME/IP-SD wire codec, primitive codecs, and TP reassembly
  protocol/       OS-independent protocol core (monotonic time, identities, SD, services, subscriptions, Fields, calls, and direct-grant state machines)
  sim/            Test/fuzz-only deterministic simulation harness (virtual clock, multi-node world, and bounded concurrency models)
  codegen/        .sidl schema & profiles.toml parser and Rust/C99/C++17 serializer code generator (someipx-gen)
  ipc/            High-performance binary IPC between the daemon and local applications
  config/         Strict TOML configuration parser, multi-file merger, and integrity validator
  platform/       OS abstraction layer, domain-bound sockets, and async TLS/DTLS backend
  transport/      Real-socket SOME/IP-SD driver (DiscoveryDriver), destination-aware UDP sockets, and batch UDP I/O
  runtime/        Domain-sharded runtime core (sessions, shard-owned execution, routing, quotas, and diagnostics)
  daemon/         Daemon process, domain-pinned reactor workers, and network/IPC I/O (produces someipxd and someipxctl)
  sdk-rs/         Rust SDK crate for applications
  sdk-c/          C99 header, header-only C++17 RAII wrapper (someipx.hpp), and library bindings
  observability/  Async rotating file logging and runtime metrics
examples/         C/C++ validation examples, reference TOML configs, and sample .sidl schemas
fuzz/             Coverage-guided cargo-fuzz targets for wire, SD, TP, E2E, IPC, config, and stateful protocol/runtime simulations
tests/            End-to-end integration, interoperability, packaging, and TC8 conformance tests
scripts/          Build, packaging, lint, and regression scripts
doc/              Bilingual user manual, architecture & standards docs, diagrams, and validation reports
```

---

## Contributing

Before modifying code or submitting pull requests, please read [AGENTS.md](AGENTS.md), which documents the repository's conventions on clean convergence (no legacy compatibility shims), documentation ownership, and code readability.
<!-- repository-only:end -->

---

## License

Dual-licensed under `MIT OR Apache-2.0`. You may choose either license; see [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
