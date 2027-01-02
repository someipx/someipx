# Local Regression & SDK API Validation

English | [简体中文](../../validation/local.md)

This document describes local automated regression entry points, prerequisites, cross-build checks, and dual-node functional validation procedures for someipx.

---

## 1. Full Local Regression

Run the primary regression script from the repository root:

```sh
# Fast check during iteration (formatting, API/vocabulary checks, Clippy, and docs)
sh scripts/test.sh --fast

# Full debug regression (skips Release LTO build)
sh scripts/test.sh --no-release

# Pre-commit / CI full regression (includes Release build; line-tables-only debug, override with CARGO_PROFILE_RELEASE_DEBUG=2)
sh scripts/test.sh
```

The script runs these stages in order (aborting on the first failure):
1. **Formatting, API & Static Analysis**: `cargo fmt --all --check`, `scripts/check-current-api.py` (forbids legacy compatibility APIs), `scripts/check-protocol-vocabulary.py`, and `cargo clippy --workspace --locked --all-targets -- -D warnings`.
2. **Test Harness Self-Tests**: Python unit tests for the TC8 Server, ETS, interoperability, performance, packaging, and dual-node runners.
3. **Workspace Unit & ETS Tests**: `cargo test --workspace --locked`, `tests/tc8/ets/run_ets.py`, and `network_acceptance`.
4. **Release Build**: `cargo build --workspace --release --locked`.
5. **Local End-to-End & Security Integration Tests**: All 51 registered scripts under `tests/integration/` (including `lifecycle_closure.py`, `ipv6_secure_e2e_interop.py`, `adversarial_flood.py`, `loopback_business.py`, and `async_load.py`) plus `crates/platform/tests/verify_secure_daemon.py`.
6. **C / C++17 SDK & Documentation Checks**: `sh scripts/test-c-application.sh` (covering C99 ABI examples compiled under `-std=c11`, `-std=c++17 -fno-exceptions` application APIs, and `-std=c++17 -fno-exceptions -fno-rtti` cross-language typed codecs) and `python3 scripts/check-docs.py`.

### Environment and Prerequisites
- **Supported Platforms**: macOS ARM64 and Linux (`x86_64` / `aarch64`); Windows and QNX are not yet part of the full local regression suite.
- **Toolchain & Dependencies**: Rust 1.85+, C99 compiler (`clang` or `gcc`), OpenSSL 3.x (set `OPENSSL_DIR` / `OPENSSL_CLI` if needed), `pkg-config`, Python 3.9+.
- **Linux IPv6 Multicast Tests**: Require `unshare`, `ip`, kernel `dummy` interfaces, and unprivileged user namespaces; tests run inside an isolated network namespace without modifying node networking.

---

## 2. Validation Categories and Coverage

### 2.1 Protocol and Core Runtime Unit Tests
- **`crates/wire`**: SOME/IP and SD codecs, primitive/typed serialization, standard test vectors and corruption recovery for all 12 E2E profiles, and TP segmentation/out-of-order reassembly.
- **`crates/ipc` & `crates/config`**: Control/data lane isolation, multi-slot large-frame buffer reuse and byte budgets, strict TOML conflict rejection, and atomic port reservation.
- **`crates/protocol`, `crates/sim`, `crates/transport`, `crates/runtime` & `crates/daemon`**: OS-independent SOME/IP-SD protocol-core conformance tests (`crates/protocol/src/internal_tests/sd_conformance/mod.rs`) and real-socket driver/fault tests (`crates/transport/src/internal_tests/discovery_driver_tests/mod.rs`), domain-sharded runtime concurrency (`multi_shard_tests`), deterministic virtual-clock stateful simulations backed by `crates/sim` (`crates/runtime/tests/stateful_simulation/main.rs` verifying 4-shard `Runtime` collaborative providing, direct grants/revocations, cross-shard calls, and exact `ShardedQuota` byte conservation; `crates/protocol/tests/sd_stateful_simulation/main.rs` verifying SOME/IP-SD phases, `1..=65535 -> 1` Session ID wraparound vs. reboot recovery, blocked/failed/duplicate transmit commits, and 1,024-peer capacity protection), embedded `DaemonBuilder` lifecycle & `Authorizer` policy-tightening tests (`crates/daemon/src/internal_tests/lifecycle_closure_tests/mod.rs`), session cleanup, late-reply isolation, and single-outcome method call semantics.
- **`crates/sdk-rs` & `crates/sdk-c`**: Async/blocking APIs, symmetric method and subscribed-event route inspection (`method_path` / `event_path`, `sx_app_method_path` / `sx_app_event_path`, `ServiceToken::event_path`), 40-symbol C99 ABI/header parity, callback lane isolation, and clean shutdown.

For TP budgets and connected UDP readiness, run these tests locally.

```sh
cargo test --locked -p someipx-wire --lib tp::resource_tests
cargo test --locked -p someipx-daemon --lib udp_registration
```

With a 128 KiB budget, complete a 64 KiB message and start four more assemblies on separate peers. The first reserves 65,536 bytes and the other three reserve 1,392 bytes each. Including four 128-byte charges, usage is 70,224 bytes. Check capacity against the live buffers and verify zero usage after expiry. On Unix, reject the worker handoff and use a stopped I/O driver to force local registration failure. Check that the connection reports failure, then retry on a live driver and receive a loopback response. Additional cases cover worker rejection, lost confirmation and timeout.

#### Outbound UDP Offloaded Send Paths

```sh
cargo test --locked -p someipx-transport --lib datagram
cargo test --locked -p someipx-daemon --lib outbound::tests
RUSTFLAGS="-D warnings" cargo zigbuild --locked --target aarch64-unknown-linux-gnu.2.31 --features someipx-daemon/vendored-openssl -p someipx-transport -p someipx-daemon --tests
```

Using test-only path counters (compiled out of Release builds) to distinguish direct sends, queued sends, and batch sends, the unit tests verify the following behaviors on macOS ARM64:
- **Direct sends and backlog ordering**: local and offloaded small-packet direct sends, FIFO backlog ordering, `WouldBlock` fallback with lazy write-only `AsyncFd` registration and zero-duplicate recovery, partial batch sends with `WouldBlock`/error/24-segment burst yield handling, fast cross-core RR timestamp safety, and offloaded `tp_separation_time_us` pacing.
- **Expired-request suppression before wire transmission**: post-registration expired RR/FF suppression (`offloaded_udp_expired_request_after_registration_does_not_direct_send`, returning `TimedOut` with zero wire packets while keeping subsequent fresh requests on direct send), and post-writable-wait expired RR/FF suppression on both local and offloaded write handles (`udp_expired_while_waiting_writable_does_not_transmit_and_keeps_connection_alive`, keeping the shared connection alive).
- **Rebuild and port quarantine**: clean teardown/rebuild plus Session ID wrap quarantine (verifying port unbindability after releasing test-side handles and automatic idle release at `UDP_RETIRED_LIFETIME` expiry with no new traffic).
- **Linux `sendmmsg(2)` batching**: Linux-only `sendmmsg(2)` tests (`linux_try_send_segments_batches_connected_std_udp_socket` and `linux_offloaded_udp_large_tp_request_uses_real_sendmmsg_batch`) and offloaded send-path unit tests cross-compile cleanly for `aarch64-unknown-linux-gnu.2.31` with `-D warnings` and passed on physical Linux ARM64 and Linux `x86_64` nodes on a prior release.

Offline decoder and 12-profile E2E mutation tests (8,192 rounds each by default; stress-testable via env var), virtual-clock stateful protocol simulations and bounded concurrency models (supporting single-seed replay via `SOMEIPX_SIM_REPLAY_SEED`, tie-breaking order via `SOMEIPX_SIM_TIE_ORDER=fifo|lifo|seeded:<seed>`, and scaling via `SOMEIPX_SIM_SEEDS` / `SOMEIPX_SIM_STEPS`), plus 10 coverage-guided `cargo-fuzz` (libFuzzer) targets in the isolated `fuzz/` package (excluded from root workspace `Cargo.lock`):

```sh
cargo tree --locked -p someipx-protocol -e normal
cargo tree --locked -p someipx-sim -e normal
cargo test --offline --locked -p someipx-runtime --test decoder_properties
SOMEIPX_DECODER_EXTRA_ROUNDS=65536 cargo test --offline --locked -p someipx-runtime --test decoder_properties
cargo test --locked -p someipx-protocol --test sd_stateful_simulation --test service_subscription_field_simulation --test method_direct_simulation
cargo test --locked -p someipx-runtime --test stateful_simulation
cargo test --locked -p someipx-sim --test integrated_simulation --test bounded_model
SOMEIPX_SIM_SEEDS=300 SOMEIPX_SIM_STEPS=500 cargo test --release --locked -p someipx-sim --test integrated_simulation
cargo test --offline --locked -p someipx-wire foundation_examples_and_corruption
cargo test --offline --locked -p someipx-wire deterministic_mutation_fuzz_all_12_e2e_profiles_never_panics

# Coverage-guided fuzzing (requires nightly Rust and cargo-fuzz; run from repository root)
# Targets: wire_message | wire_sd | wire_tp | wire_e2e | ipc_frame | config_toml
#          runtime_stateful | sd_stateful | method_direct_stateful | integrated_stateful
cargo +nightly fuzz run wire_message -- -max_total_time=60
cargo +nightly fuzz run runtime_stateful -- -max_len=256 -runs=12000
cargo +nightly fuzz run sd_stateful -- -max_len=256 -runs=25000
cargo +nightly fuzz run method_direct_stateful -- -max_len=256 -runs=20000
cargo +nightly fuzz run integrated_stateful -- -max_len=512 -runs=20000
```

### 2.2 Local End-to-End & Fault Injection (`tests/integration/`)
<a id="22-local-e2e-and-fault-injection"></a>

Key integration scenarios covered by `scripts/test.sh`:
- **Discovery & Subscriptions** (`discovery_minor.py`, `sd_subscription.py`, `static_events.py`): Version filtering, TTL transitions, dropped-ACK retries and late recovery, shared Eventgroup teardown, and capacity isolation.
- **TP Reassembly Timeouts** (`tp_timeout.py`): Cleanup and normal reassembly across `80 / 800 / 2400 ms` timeout settings.
- **Concurrency & Capacity Ceilings** (`application_races.py`, `multi_domain_concurrency.py`, `full_sessions.py`, `loopback_business.py`): Multi-domain concurrent centralized RR/events, cross-domain single-app cancel/disconnect and per-domain pause isolation, 128 in-flight call ceiling, diagnostic CLI availability at 128 full sessions, multi-app races, and zero resource leak on exit. For malformed-input concurrency see [Performance & Mixed-Load Validation](performance.md#malformed-input-with-live-traffic).
- **Lifecycle Closure & Hybrid Direct Fan-Out** (`lifecycle_health.py`, `lifecycle_closure.py`): Multi-provider exclusive Method ownership races and late deferred-reply isolation across `SIGKILL` daemon restarts; single-provider simultaneous E2E `P04` and multi-segment UDP TP event fan-out across local `socketpair` direct, local centralized, and remote SOME/IP-SD UDP/TCP subscribers with concurrent cross-process revocation; fail-closed SDK reconciliation on `Authorizer` / `authorize_direct` policy tightening, varied recovery orders, domain pause/resume under saturated single-worker callbacks, and post-exit `someipxctl status` return to zero.
- **Security, Adversarial Floods & Independent-Peer IPv6+TLS/DTLS+E2E Interop** (`certificate_matrix.py`, `slow_handshake.py`, `sd_secure_conditions.py`, `security_production.py`, `pkcs11_security.py`, `input_defense.py`, `adversarial_flood.py`, `ipv6_secure_e2e_interop.py`, `log_storage_failure.py`): TLS/DTLS certificate validation (expired, revoked, untrusted CA, wrong subject), stateless DTLS cookie exchange and slow-handshake cancellation, online certificate reload, PKCS#11 config validation (plus automated live SoftHSMv2 + OpenSSL 3 `pkcs11` provider mTLS handshake and reload whenever SoftHSMv2 is installed; pass `--require-softhsm` to fail when absent), concurrent high-density UDP TP fragment floods + cookie-less/forged-cookie DTLS & slow TLS/DTLS handshake storms + malformed SD/SOME/IP datagrams alongside live UDP/TCP/TLS/DTLS traffic (`adversarial_flood.py`), zero-`someipx`-dependency Python + OpenSSL peer over IPv6 `[::1]` TLS/DTLS with E2E `P04` (including 8-byte SOME/IP header prefix protection) and `P04m`/`P07m` interoperating bidirectionally with Rust and C99 applications (`ipv6_secure_e2e_interop.py`), and full-disk log isolation.

#### Application Socket Buffers
<a id="application-socket-buffers"></a>

Run these focused checks when verifying per-domain UDP/TCP/TLS/DTLS socket buffer requests, config validation, and endpoint reload isolation.

`network_smoke.py` compares UDP status with an independent socket. The secure daemon test checks custom DTLS requests. The Linux daemon unit test checks send buffer clamping, requests a 4096-byte loopback receive buffer, sends 128 datagrams of 1024 bytes without reading, verifies the drop counter increases, then closes and rebinds the same address to verify counter isolation.

```sh
cargo test --locked -p someipx-platform
cargo test --locked -p someipx-daemon changed_buffer_settings
python3 tests/integration/config_check.py
python3 tests/integration/network_smoke.py
python3 tests/integration/ipv6_events.py
OPENSSL_CLI="$(command -v openssl)" python3 crates/platform/tests/verify_secure_daemon.py
# Linux
cargo test --locked -p someipx-daemon udp_snapshot_tracks_clamping_overflow_and_socket_replacement
```

The Linux ARM64 VM (Kernel 7.0.14, prior release) passed the loopback overflow and socket replacement test; macOS ARM64 (`v0.4.0`) passed the IPv4 status check and IPv6 unicast, multicast, and DTLS tests. These tests do not measure physical link loss or target ECU throughput.

### 2.3 C SDK and Release Package Validation
<a id="23-c-sdk-and-package-validation"></a>

- **C / C++17 SDK Regression and Sanitizer Gate**:
  - `sh scripts/test-c-application.sh` verifies all 40 exported symbols against `someipx.h` (`python3 scripts/check-c-exports.py`), compiles and runs all 5 C99 ABI examples under `-std=c11` (`examples/c_discovery.c`, `examples/c_application.c`, `examples/c_api_contract.c`, `examples/c_typed_codec.c`, `examples/c_embed_hooks.c`), plus `examples/cpp_application.cpp` under `-std=c++17 -fno-exceptions` and `examples/cpp_typed_codec.cpp` under `-std=c++17 -fno-exceptions -fno-rtti` (including cross-language `C99 provider <-> C++17 consumer` live daemon roundtrips);
  - `sh scripts/test-c-sanitizers.sh` compiles and runs all 7 C99 ABI and C++17 validation programs with `-fsanitize=address,undefined -fno-omit-frame-pointer` against a live `someipxd`.
- **Package Build & Offline Self-Test**:

```sh
sh scripts/package.sh
# After extracting, verify offline Rust SDK tests inside the package
(cd rust && cargo test --locked --offline --workspace)
```

The packager includes only shipped sources, headers, binaries, vendored dependencies (`rust/vendor/`), and fixed test inputs—excluding captures, logs, and macOS extended attributes—and verifies extracted Rust/C manual examples, codegen, and an ETS subset under an empty Cargo cache.

#### Publishing the SDK with GitHub Actions

[Main CI](../../../.github/workflows/ci.yml) runs Linux `x86_64` and ARM64 regression and Windows core checks. [macOS CI](../../../.github/workflows/ci-macos.yml) runs independently and cancels older Mac checks for the same branch or pull request. Pull requests run debug regression. Pushes to `main` include a Release build. Both run packaging script unit tests without producing SDK archives.

Pull requests also run a separate [paired Release IPC comparison](performance.md#ipc-regression) on Linux `x86_64`.

Starting **Release** manually runs [SDK packaging](../../../.github/workflows/package.yml) in parallel for Linux `x86_64` and Linux ARM64. Linux builds use Zig with a glibc 2.31 baseline and check symbol versions. Run **SDK package** separately for optional Windows GNU cross-build, extraction and offline compilation checks.

Each platform runs `sh scripts/package.sh --build-only` with its own build cache. On macOS, the build job verifies the archive before uploading it to avoid waiting for a second runner. Rerunning a failed verification also rebuilds the macOS archive. On Linux, a separate runner of the same architecture downloads and verifies the archive. Rerunning that verification job reuses the original archive.

macOS CI and macOS Release use `macos-26`. For runs from this repository, the [retry workflow](../../../.github/workflows/retry-macos.yml) retries the Mac job and its dependent jobs up to twice when GitHub reports insufficient capacity, the Mac was never assigned, no steps ran and no other job failed. Manual cancellation, build errors and test failures do not trigger retries.

All platforms run `sh scripts/test-package.sh TARGET ARCHIVE` to verify SHA-256 and test offline with an empty Cargo home. The bundled examples reuse the extracted workspace build. The external client builds independently. The codec fixture deliberately occupies a UDP port to test recovery from a collision on first attachment. Other configuration errors fail immediately.

1. Open **Actions → Release → Run workflow**, select `main` and set `release_tag` to the version shared by all workspace crates. Leave `dry_run` enabled to verify an existing version without writing a tag or release.
2. The [Linux release workflow](../../../.github/workflows/release.yml) checks only the latest main CI run for the same commit on this repository’s `main`. It waits for pending checks, stops on failure or cancellation, and runs CI if no matching run exists. Each verified Linux archive gets a separate `.sha256` file.
3. Confirm the commit and version, then clear `dry_run` to publish. The workflow uploads the two Linux archives and their checksums and verifies the draft asset digests before publication. Existing tags are never replaced. If upload fails, inspect and remove the unpublished draft from that run before rerunning failed jobs.
4. The Linux workflow dispatches [macOS Release](../../../.github/workflows/release-macos.yml) independently and finishes without waiting for a Mac. Dry runs skip publication on both platforms and stop Mac verification if `main` moved before dispatch. For publication the Mac workflow builds the original tag and checks its commit and release ID before adding the archive and checksum. The repository must allow adding assets to published releases.
5. If dispatch fails, rerun just the dispatch job. If the Mac build or upload fails, rerun failed jobs in macOS Release. Existing assets with matching digests are skipped. Conflicting files stop the upload. Linux assets stay unchanged.

#### Cross-Target Packaging Validation
<a id="cross-target-packaging-validation"></a>

For constrained embedded Linux targets (such as ARM64 boards or target ECU nodes), **always cross-compile binaries, test executables, and SDK packages on the development host with `cargo zigbuild`** and sync only the compiled artifacts and scripts to the target—do not run whole-workspace `cargo build`, `clippy`, or `cargo-fuzz` natively on embedded Linux boards (only when a check must dynamically link a target-only system module such as OpenSSL 3 `pkcs11-provider` without a local sysroot should you run a minimal single-crate build on the target):

```sh
sh scripts/package.sh --zigbuild --vendored-openssl --target aarch64-unknown-linux-gnu.2.31
sh scripts/package.sh --zigbuild --vendored-openssl --target x86_64-unknown-linux-gnu.2.31

# Cross-compile unit-test binaries only and copy them to the target for execution
cargo zigbuild --locked --target aarch64-unknown-linux-gnu.2.31 --features someipx-daemon/vendored-openssl \
  --no-run -p someipx-platform -p someipx-daemon
```

Verified status:
- **Linux (`x86_64` / `aarch64`, glibc 2.31 baseline)**: Daemon statically links vendored OpenSSL 3.x with ELF symbol versions `<= GLIBC_2.30`; verified on physical Linux `x86_64` and `aarch64` nodes (prior release) across offline package tests, E2E, TLS/DTLS, C99 examples, and ETS (`v0.4.0` physical-node re-validation pending).
- **macOS ARM64**: Runs natively with the dynamic library at `@rpath/libsomeipx_sdk_c.dylib`; verified locally on `v0.4.0`.
- **Windows (`x86_64-pc-windows-gnu`)**: Toolchain build, C DLL/import-lib link, and offline checks pass; not yet executed on a Windows target (named-pipe local IPC not yet implemented). QNX has not been built (requires vendor SDP).

#### Physical Dual-Node Validation
<a id="physical-dual-node-validation"></a>

Dual-node tests use two Gigabit-Ethernet-connected Linux nodes (MTU 1500); the controller only orchestrates start/stop and result collection over SSH while all SOME/IP traffic crosses physical NICs (the four bidirectional suites below passed on a prior release; `v0.4.0` re-validation is pending):

| Role | Reference Hardware & Kernel | Example Network Interface |
| --- | --- | --- |
| ARM64 Node | Quad-core Cortex-A72 (`aarch64`, 3.7 GiB RAM), Linux Kernel 6.18 | `eth0` (GbE) |
| `x86_64` Node | 6-core / 12-thread `x86_64` (13 GiB RAM), Linux Kernel 7.2 | `eth1` (GbE) |

After deploying the packages and cross-compiled examples (`network_acceptance`, `e2e_peer`, `performance-server`) to both nodes, run bidirectional functional, C99, E2E, and TLS/DTLS validation (replacing `<arm64-host>`, `<x86-host>`, IPs, and interfaces with your environment):

```sh
python3 tests/acceptance/two_host.py --packages --no-capture \
  --local-ssh <arm64-host> --local-root "$ARM64_SDK" --local-ip <arm64-ip> --local-interface <arm64-iface> \
  --ssh <x86-host> --remote-root "$X86_SDK" --remote-ip <x86-ip> --remote-interface <x86-iface> \
  --output target/physical-functional

for topic in c e2e security; do
  python3 tests/acceptance/physical.py --packages --topic "$topic" \
    --local-ssh <arm64-host> --local-root "$ARM64_SDK" --local-ip <arm64-ip> --local-interface <arm64-iface> \
    --ssh <x86-host> --remote-root "$X86_SDK" --remote-ip <x86-ip> --remote-interface <x86-iface> \
    --output "target/physical-$topic"
done
```

All four bidirectional suites passed on the physical nodes on a prior release (covering 0–64 KiB UDP/TCP, FF, unicast/multicast TP events, Fields, Offer expiry and token recovery, C99 typed communication, `P04`/`P07`/`P07m`/`P08m`/`P44m` E2E fault injection and recovery, and strict TLS/DTLS certificate rejection; `--no-capture` is used when a target node lacks `tcpdump`). For throughput and 6-hour soak results see [Performance & Endurance Validation](performance.md#physical-gigabit-link-measurements).

### 2.4 Standard Data Types and Cross-Language E2E Validation
<a id="standard-types-cross-language-validation"></a>

- `cargo test --locked -p someipx-wire -p someipx-codegen`: Verifies `.sidl` / `profiles.toml` / `override.toml` codegen (Rust, C99, and `--cpp-header` zero-dependency C++17 RAII), golden reference vectors, all 12 E2E profiles, and `crates/codegen/tests/differential_fuzz/main.rs` 3-way (`Rust 2024 == C11 == C++17 -fno-exceptions -fno-rtti` under ASAN+UBSAN with C/C++ heap leak counters) valid + malformed wire byte-stream differential property testing (scalable via `SOMEIPX_CODEGEN_DIFF_SEEDS=30 SOMEIPX_CODEGEN_DIFF_CASES=24`).
- `python3 tests/integration/e2e.py` and `python3 tests/integration/ipv6_secure_e2e_interop.py`: Dual-daemon UDP and single-node E2E validation plus independent Python/OpenSSL peer IPv6 `[::1]` TLS/DTLS + E2E (`P04`/`P04m`/`P07m`) bidirectional interop across Rust and C99 applications.
- `python3 tests/tc8/ets/run_ets.py`: Per-case Rust and C99 ETS checks for standard types and E2E (see [TC8 Validation](tc8.md#running-516-ets-locally)).

### 2.5 Interface-Loss Notification Latency Check

```sh
cargo test --locked -p someipx-daemon --lib controlled_interface_loss_to_sdk_callback -- --nocapture
cargo test --locked -p someipx-daemon --lib interface_down_up_interleaved_with_saturated_single_worker_pools -- --nocapture
```

Verifies the daemon delivers interface-loss and control-state callbacks within milliseconds with zero deadlock even when single-worker method and subscription callback pools are saturated across repeated link down/up transitions (excluding physical link-down and OS reporting time).

---

### 2.6 Local Direct Transport & Cross-Target Checks

- `cargo test --locked -p someipx-ipc --lib rights_`: Tests adjacent frames around descriptor passing, 512 KiB payloads, duplicate/misplaced descriptors, and post-close EOF.
- `python3 tests/integration/direct_rr.py --scenario 1`: Tests local direct RR (zero centralized forwarding, no duplicate outcomes), centralized fallback for ungranted methods, and token invalidation + re-grant across daemon restart (verified on macOS ARM64; functional check, not throughput).
- `cargo test --locked -p someipx-runtime --lib -- ff_and_scoped_event token_notifications_are_scoped`: Verifies FF and event direct channels, subscription deduplication, revocation, and publish queue accounting; on macOS ARM64 also pauses `someipxd` via `SIGSTOP`/`SIGCONT` to verify direct and centralized subscriptions stay isolated.
- Cross-compilation verified on the development host for Linux ARM64 (IPC, Rust SDK, C SDK) and Windows GNU `x86_64` C SDK DLL; Windows target execution remains pending.

## 3. Scope and Known Limitations
- **Verified on `v0.4.0`**: macOS ARM64 passed full `scripts/test.sh` local regression (including the 135-case local ETS subset), offline deterministic stateful simulations, all 10 coverage-guided `cargo-fuzz` targets (nightly `cargo-fuzz` + LLVM ASAN, zero crashes or sanitizer findings), the 7-program C99 ABI and C++17 ASAN+UBSAN gate, offline SDK packaging, and the paired local `ipc-reference` regression check.
- **Measured on prior releases (`v0.4.0` re-validation pending)**: Local regressions use loopback or Linux virtual network namespaces. Physical dual-node package suites (functional, C99, E2E, TLS/DTLS), native Linux platform checks (Linux ARM64 Kernel 6.18.60 and Linux `x86_64` Kernel 7.2 covering `someipx-platform` socket options and DSCP/QoS, `sd_notify`, TCP keepalive timers, live SoftHSMv2 + OpenSSL 3.5 `pkcs11-provider` mTLS handshake and reload, 802.1Q VLAN multicast isolation, and `g++ 14` UBSAN), vSomeIP 3.8.0 bidirectional interop, and external TC8 §5.1.5 Server suites passed on earlier releases (including the `v0.3.0` baseline) and remain to be re-run on `v0.4.0` (including re-checking multi-domain centralized RR throughput on Linux).
- **Platform and campaign limits**: The tested embedded ARM64 kernel uses a 39-bit user VA space (`CONFIG_ARM64_VA_BITS_39`) where `gcc 14` ASAN's 48-bit mapping aborts at startup; full C99/C++17 ASAN+UBSAN passed on macOS ARM64. Sustained multi-hour `cargo-fuzz` campaigns, scheduled CI fuzzing, multi-NIC switching, and target automotive ECU qualification remain open.
- **Related references**: For SD unicast Session ID wrap validation see [TC8 Validation](tc8.md#22-standalone-sd-session-id-wrap-check); for daemon, IPC, network, and SDK memory and queue ceilings see [Runtime & Resource Budget Reference](../user/runtime.md#deployment-resource-budget-reference).
