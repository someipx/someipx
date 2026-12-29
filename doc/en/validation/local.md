# Local Regression & SDK API Validation

English | [简体中文](../../validation/local.md)

This document describes local automated regression entry points, prerequisites, cross-build checks, and dual-host functional validation procedures for someipx.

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
2. **Test Harness Self-Tests**: Python unit tests for the TC8 Server, ETS, interoperability, performance, packaging, and dual-host runners.
3. **Workspace Unit & ETS Tests**: `cargo test --workspace --locked`, `tests/tc8/ets/run_ets.py`, and `network_acceptance`.
4. **Release Build**: `cargo build --workspace --release --locked`.
5. **Local End-to-End & Security Integration Tests**: All 51 registered scripts under `tests/integration/` (including `lifecycle_closure.py`, `ipv6_secure_e2e_interop.py`, `adversarial_flood.py`, `loopback_business.py`, and `async_load.py`) plus `crates/platform/tests/verify_secure_daemon.py`.
6. **C / C++17 SDK & Documentation Checks**: `sh scripts/test-c-application.sh` (covering C99, `-std=c++17 -fno-exceptions` application APIs, and `-std=c++17 -fno-exceptions -fno-rtti` cross-language typed codecs) and `python3 scripts/check-docs.py`.

### Environment and Prerequisites
- **Supported Platforms**: macOS (`arm64`) and Linux (`x86_64` / `aarch64`); Windows and QNX are not yet part of the full local regression suite.
- **Toolchain & Dependencies**: Rust 1.85+, C99 compiler (`clang` or `gcc`), OpenSSL 3.x (set `OPENSSL_DIR` / `OPENSSL_CLI` if needed), `pkg-config`, Python 3.9+.
- **Linux IPv6 Multicast Tests**: Require `unshare`, `ip`, kernel `dummy` interfaces, and unprivileged user namespaces; tests run inside an isolated network namespace without modifying host networking.

---

## 2. Validation Categories and Coverage

### 2.1 Protocol and Core Runtime Unit Tests
- **`crates/wire`**: SOME/IP and SD codecs, primitive/typed serialization, standard test vectors and corruption recovery for all 12 E2E profiles, and TP segmentation/out-of-order reassembly.
- **`crates/ipc` & `crates/config`**: Control/data lane isolation, multi-slot large-frame buffer reuse and byte budgets, strict TOML conflict rejection, and atomic port reservation.
- **`crates/protocol`, `crates/sim`, `crates/transport`, `crates/runtime` & `crates/daemon`**: OS-independent SOME/IP-SD protocol-core conformance tests (`crates/protocol/src/sd/conformance_tests.rs`) and real-socket driver/fault tests (`crates/transport/src/internal_tests/discovery_driver_tests.rs`), domain-sharded runtime concurrency (`multi_shard_tests`), deterministic virtual-clock stateful simulations backed by `crates/sim` (`crates/runtime/tests/stateful_simulation.rs` verifying 4-shard `Runtime` collaborative providing, direct grants/revocations, cross-shard calls, and exact `ShardedQuota` byte conservation; `crates/protocol/tests/sd_stateful_simulation.rs` verifying SOME/IP-SD phases, `1..=65535 -> 1` Session ID wraparound vs. reboot recovery, blocked/failed/duplicate transmit commits, and 1,024-peer capacity protection), embedded `DaemonBuilder` lifecycle & `Authorizer` policy-tightening tests (`crates/daemon/src/internal_tests/lifecycle_closure_tests.rs`), session cleanup, late-reply isolation, and single-outcome method call semantics.
- **`crates/sdk-rs` & `crates/sdk-c`**: Async/blocking APIs, symmetric method and subscribed-event route inspection (`method_path` / `event_path`, `sx_app_method_path` / `sx_app_event_path`, `ServiceToken::event_path`), 40-symbol C99 ABI/header parity, callback lane isolation, and clean shutdown.

For TP budgets and connected UDP readiness, run these tests locally.

```sh
cargo test --locked -p someipx-wire --lib tp::resource_tests
cargo test --locked -p someipx-daemon --lib udp_registration
```

With a 128 KiB budget, complete a 64 KiB message and start four more assemblies on separate peers. The first reserves 65,536 bytes and the other three reserve 1,392 bytes each. Including four 128-byte charges, usage is 70,224 bytes. Check capacity against the live buffers and verify zero usage after expiry. On Unix, reject the worker handoff and use a stopped I/O driver to force local registration failure. Check that the connection reports failure, then retry on a live driver and receive a loopback response. Additional cases cover worker rejection, lost confirmation and timeout.

#### Outbound UDP Offloaded Send Paths and Local Comparison

```sh
cargo test --locked -p someipx-transport --lib datagram
cargo test --locked -p someipx-daemon --lib outbound::tests
RUSTFLAGS="-D warnings" cargo zigbuild --locked --target aarch64-unknown-linux-gnu.2.31 --features someipx-daemon/vendored-openssl -p someipx-transport -p someipx-daemon --tests
```

Using test-only path counters (compiled out of release builds) to distinguish direct sends, queued sends, and batch sends, the unit tests verified on macOS ARM64: local and offloaded small-packet direct sends, post-registration expired RR/FF direct-send suppression (`offloaded_udp_expired_request_after_registration_does_not_direct_send`, returning `TimedOut` with zero wire packets while keeping the established association on direct send for subsequent fresh requests), post-writable-wait expired RR/FF suppression on both local and offloaded write handles (`udp_expired_while_waiting_writable_does_not_transmit_and_keeps_connection_alive`, verifying zero wire packets and continued reuse of the shared connection), backlog FIFO ordering, `WouldBlock` fallback with lazy write-only `AsyncFd` registration and zero-duplicate recovery, partial batch sends with `WouldBlock` / error / 24-segment burst yield handling, fast cross-core RR timestamp safety, offloaded `tp_separation_time_us` pacing, and clean teardown/rebuild plus Session ID wrap quarantine (verifying port unbindability after releasing test-side handles and automatic idle port release at `UDP_RETIRED_LIFETIME` expiry without any new traffic). The Linux-only `sendmmsg(2)` tests (`linux_try_send_segments_batches_connected_std_udp_socket` and `linux_offloaded_udp_large_tp_request_uses_real_sendmmsg_batch`) and offloaded send-path unit tests cross-compiled cleanly for `aarch64-unknown-linux-gnu.2.31` with `-D warnings` and passed on both Linux ARM64 and Linux x86_64 physical nodes.

Local macOS ARM64 comparison (Release build, `someipxd --workers 4`, loopback `lo0`, medians across 5 alternating before/after rounds, C SDK client against native UDP peers; zero packet loss and zero timeouts; macOS lacks `sendmmsg(2)`, so each 64 KiB TP request issues 48 `send(2)` syscalls):

| Workload | Before P50 / P99 / P99.9 (µs) | After P50 / P99 / P99.9 (µs) | Before (calls/s) | After (calls/s) | Datagrams/round |
| --- | --- | --- | --- | --- | --- |
| Local 64 B UDP RR (5,000 calls) | 64.0 / 141.0 / 173.0 | 65.0 / 144.0 / 193.0 | 13,764 | 13,630 | 5,000 |
| Offloaded 64 B UDP RR (5,000 calls) | 70.0 / 149.0 / 193.0 | 71.0 / 158.0 / 212.0 | 12,664 | 12,516 | 5,000 |
| Offloaded 64 KiB UDP TP RR (400 calls) | 326.0 / 498.0 / 558.0 | 315.0 / 482.0 / 514.0 | 3,050 | 3,113 | 19,200 |
| Offloaded 64 B RR + 100 Hz × 64 KiB Events (3,000 calls) | 71.0 / 166.0 / 247.0 | 70.0 / 162.0 / 205.0 | 12,378 | 12,577 | 3,000 (150/150 events, 0 loss) |

Median daemon CPU time for the suite went from 0.601 s (44.4%) to 0.598 s (44.1%), and P99.9 under concurrent event traffic fell from 247.0 to 205.0 µs. For Linux syscall counts and wired RR latency under 16 concurrent subscriptions, see the [physical UDP comparison](performance.md#udp-send-mixed).

Offline decoder and 12-profile E2E mutation tests (8,192 rounds each by default; stress-testable via env var), virtual-clock stateful protocol simulations (scalable via `SOMEIPX_SIM_SEEDS` / `SOMEIPX_SIM_STEPS`), plus 8 coverage-guided `cargo-fuzz` (libFuzzer) targets in the isolated `fuzz/` package (excluded from root workspace `Cargo.lock`):

```sh
cargo test --offline --locked -p someipx-runtime --test decoder_properties
SOMEIPX_DECODER_EXTRA_ROUNDS=65536 cargo test --offline --locked -p someipx-runtime --test decoder_properties
cargo test --locked -p someipx-runtime --test stateful_simulation -p someipx-protocol --test sd_stateful_simulation
SOMEIPX_SIM_SEEDS=300 SOMEIPX_SIM_STEPS=500 cargo test --release --locked -p someipx-runtime --test stateful_simulation -p someipx-protocol --test sd_stateful_simulation
cargo test --offline --locked -p someipx-wire foundation_examples_and_corruption
cargo test --offline --locked -p someipx-wire deterministic_mutation_fuzz_all_12_e2e_profiles_never_panics

# Coverage-guided fuzzing (requires nightly Rust and cargo-fuzz; run from repository root)
# Targets: wire_message | wire_sd | wire_tp | wire_e2e | ipc_frame | config_toml | runtime_stateful | sd_stateful
cargo +nightly fuzz run wire_message -- -max_total_time=60
cargo +nightly fuzz run runtime_stateful -- -max_len=256 -runs=12000
cargo +nightly fuzz run sd_stateful -- -max_len=256 -runs=25000
```

The ETS session wrap fixture sends its initial Offer after the receiver drains stale multicast traffic. The local direct event test waits for both subscriptions to become `Active` before checking the first publication.

### 2.2 Local End-to-End & Fault Injection (`tests/integration/`)
<a id="22-local-e2e-and-fault-injection"></a>

Key integration scenarios covered by `scripts/test.sh`:
- **Discovery & Subscriptions** (`discovery_minor.py`, `sd_subscription.py`, `static_events.py`): Version filtering, TTL transitions, dropped-ACK retries and late recovery, shared Eventgroup teardown, and capacity isolation.
- **TP Reassembly Timeouts** (`tp_timeout.py`): Cleanup and normal reassembly across `80 / 800 / 2400 ms` timeout settings.
- **Concurrency & Capacity Ceilings** (`application_races.py`, `multi_domain_concurrency.py`, `full_sessions.py`, `loopback_business.py`): Multi-domain concurrent centralized RR/events, cross-domain single-app cancel/disconnect and per-domain pause isolation, 128 in-flight call ceiling, diagnostic CLI availability at 128 full sessions, multi-app races, and zero resource leak on exit. For malformed-input concurrency see [Performance & Mixed-Load Validation](performance.md#malformed-input-with-live-traffic).
- **Lifecycle Closure & Hybrid Direct Fan-Out** (`lifecycle_health.py`, `lifecycle_closure.py`): Multi-provider exclusive Method ownership races and late deferred-reply isolation across `SIGKILL` daemon restarts; single-provider simultaneous E2E `P04` and multi-segment UDP TP event fan-out across local `socketpair` direct, local centralized, and remote SOME/IP-SD UDP/TCP subscribers with concurrent cross-process revocation; fail-closed SDK reconciliation on `Authorizer` / `authorize_direct` policy tightening, varied recovery orders, domain pause/resume under saturated single-worker callbacks, and post-exit `someipxctl status` return to zero.
- **Security, Adversarial Floods & Independent-Peer IPv6+TLS/DTLS+E2E Interop** (`certificate_matrix.py`, `slow_handshake.py`, `sd_secure_conditions.py`, `security_production.py`, `pkcs11_security.py`, `input_defense.py`, `adversarial_flood.py`, `ipv6_secure_e2e_interop.py`, `log_storage_failure.py`): TLS/DTLS certificate validation (expired, revoked, untrusted CA, wrong subject), stateless DTLS cookie exchange and slow-handshake cancellation, online certificate reload, PKCS#11 config validation (plus automated live SoftHSMv2 + OpenSSL 3 `pkcs11` provider mTLS handshake and reload whenever SoftHSMv2 is installed; pass `--require-softhsm` to fail when absent), concurrent high-density UDP TP fragment floods + cookie-less/forged-cookie DTLS & slow TLS/DTLS handshake storms + malformed SD/SOME/IP datagrams alongside live UDP/TCP/TLS/DTLS traffic (`adversarial_flood.py`), zero-`someipx`-dependency Python + OpenSSL peer over IPv6 `[::1]` TLS/DTLS with E2E `P04` (including 8-byte SOME/IP header prefix protection) and `P04m`/`P07m` interoperating bidirectionally with Rust and C99 applications (`ipv6_secure_e2e_interop.py`), and full-disk log isolation.

#### Business Socket Buffers
<a id="business-socket-buffers"></a>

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

The Linux ARM64 VM (kernel 7.0.14) passed the loopback overflow and socket replacement test. On macOS ARM64, the IPv4 status check and IPv6 unicast, multicast and DTLS tests passed. These tests do not measure physical link loss or target ECU throughput.

### 2.3 C SDK and Release Package Validation
<a id="23-c-sdk-and-package-validation"></a>

- **C / C++17 SDK Regression and Sanitizer Gate**:
  - `sh scripts/test-c-application.sh` verifies all 40 exported symbols against `someipx.h` (`python3 scripts/check-c-exports.py`) and builds/runs C99 probes (`c_discovery_probe.c`, `c_application_probe.c`, `c_api_contract_probe.c`, `c_typed_codec_probe.c`, `c_e2e_probe.c`), `examples/cpp_application_probe.cpp` under `-std=c++17 -fno-exceptions`, and `examples/cpp_typed_codec_probe.cpp` under `-std=c++17 -fno-exceptions -fno-rtti` (including cross-language `C99 provider <-> C++17 consumer` live daemon roundtrips);
  - `sh scripts/test-c-sanitizers.sh` compiles and runs all 7 C99 and C++17 validation probes (including `c_embed_hooks_probe.c` and `cpp_typed_codec_probe.cpp`) with `-fsanitize=address,undefined -fno-omit-frame-pointer` against a live `someipxd`.
- **Package Build & Offline Self-Test**:

```sh
sh scripts/package.sh
# After extracting, verify offline Rust SDK tests inside the package
(cd rust && cargo test --locked --offline --workspace)
```

The packager includes only shipped sources, headers, binaries, vendored dependencies (`rust/vendor/`), and fixed test inputs—excluding captures, logs, and macOS extended attributes—and verifies extracted Rust/C manual examples, codegen, and an ETS subset under an empty Cargo cache.

#### Publishing the SDK with GitHub Actions

[Main CI](../../../.github/workflows/ci.yml) runs Linux x86-64 and ARM64 regression and Windows core checks. [macOS CI](../../../.github/workflows/ci-macos.yml) runs independently and cancels older Mac checks for the same branch or pull request. Pull requests run debug regression. Pushes to `main` include a Release build. Both run packaging script unit tests without producing SDK archives.

Pull requests also run a separate [paired Release IPC comparison](performance.md#ipc-regression) on Linux x86-64.

Starting **Release** manually runs [SDK packaging](../../../.github/workflows/package.yml) in parallel for Linux x86-64 and Linux ARM64. Linux builds use Zig with a glibc 2.31 baseline and check symbol versions. Run **SDK package** separately for optional Windows GNU cross-build, extraction and offline compilation checks.

Each platform runs `sh scripts/package.sh --build-only` with its own build cache. On macOS, the build job verifies the archive before uploading it to avoid waiting for a second runner. Rerunning a failed verification also rebuilds the macOS archive. On Linux, a separate runner of the same architecture downloads and verifies the archive. Rerunning that verification job reuses the original archive.

macOS CI and macOS Release use `macos-26`. For runs from this repository, the [retry workflow](../../../.github/workflows/retry-macos.yml) retries the Mac job and its dependent jobs up to twice when GitHub reports insufficient capacity, the Mac was never assigned, no steps ran and no other job failed. Manual cancellation, build errors and test failures do not trigger retries.

All platforms run `sh scripts/test-package.sh TARGET ARCHIVE` to verify SHA-256 and test offline with an empty Cargo home. The bundled examples reuse the extracted workspace build. The external client builds independently. The codec fixture deliberately occupies a UDP port to test recovery from a collision on first attachment. Other configuration errors fail immediately.

1. Open **Actions → Release → Run workflow**, select `main` and set `release_tag` to the version shared by all workspace crates. Leave `dry_run` enabled to verify an existing version without writing a tag or release.
2. The [Linux release workflow](../../../.github/workflows/release.yml) checks only the latest main CI run for the same commit on this repository’s `main`. It waits for pending checks, stops on failure or cancellation, and runs CI if no matching run exists. Each verified Linux archive gets a separate `.sha256` file.
3. Confirm the commit and version, then clear `dry_run` to publish. The workflow uploads the two Linux archives and their checksums and verifies the draft asset digests before publication. Existing tags are never replaced. If upload fails, inspect and remove the unpublished draft from that run before rerunning failed jobs.
4. The Linux workflow dispatches [macOS Release](../../../.github/workflows/release-macos.yml) independently and finishes without waiting for a Mac. Dry runs skip publication on both platforms and stop Mac verification if `main` moved before dispatch. For publication the Mac workflow builds the original tag and checks its commit and release ID before adding the archive and checksum. The repository must allow adding assets to published releases.
5. If dispatch fails, rerun just the dispatch job. If the Mac build or upload fails, rerun failed jobs in macOS Release. Existing assets with matching digests are skipped. Conflicting files stop the upload. Linux assets stay unchanged.

#### Cross-Compiling and Packaging from the Build Host
<a id="cross-target-packaging-from-macos"></a>

For constrained embedded Linux targets (such as ARM64 boards or target ECU nodes), **always cross-compile binaries, test executables, and SDK packages on the development host with `cargo zigbuild`** and sync only the compiled artifacts and scripts to the target—do not run whole-workspace `cargo build`, `clippy`, or `cargo-fuzz` natively on embedded Linux boards (only when a check must dynamically link a target-only system module such as OpenSSL 3 `pkcs11-provider` without a local sysroot should you run a minimal single-crate build on the target):

```sh
sh scripts/package.sh --zigbuild --vendored-openssl --target aarch64-unknown-linux-gnu.2.31
sh scripts/package.sh --zigbuild --vendored-openssl --target x86_64-unknown-linux-gnu.2.31

# Cross-compile unit-test binaries only and copy them to the target for execution
cargo zigbuild --locked --target aarch64-unknown-linux-gnu.2.31 --features someipx-daemon/vendored-openssl \
  --no-run -p someipx-platform -p someipx-daemon
```

Verified status:
- **Linux (`x86_64` / `aarch64`, glibc 2.31 baseline)**: Daemon statically links vendored OpenSSL 3.x with ELF symbol versions `<= GLIBC_2.30`; verified on physical `x86_64` and `aarch64` Linux hosts across offline package tests, E2E, TLS/DTLS, C99 probes, and ETS.
- **macOS (`arm64`)** runs natively with the dynamic library at `@rpath/libsomeipx_sdk_c.dylib`.
- **Windows (`x86_64-pc-windows-gnu`)**: Toolchain build, C DLL/import-lib link, and offline checks pass; not yet executed on Windows (named-pipe local IPC not yet implemented). QNX has not been built (requires vendor SDP).

#### Physical Dual-Host Gigabit Link (Linux ARM64 & `x86_64`)
<a id="physical-dual-host-validation"></a>

Dual-host tests use two Gigabit-Ethernet-connected Linux hosts (MTU 1500); the controller only orchestrates start/stop and result collection over SSH while all SOME/IP traffic crosses physical NICs:

| Role | Reference Hardware & Kernel | Example Business Interface |
| --- | --- | --- |
| ARM64 Node | Quad-core Cortex-A72 (`aarch64`, 3.7 GiB RAM), Linux Kernel 6.18 | `eth0` (GbE) |
| x86_64 Node | 6-core / 12-thread `x86_64` (13 GiB RAM), Linux Kernel 7.2 | `eth1` (GbE) |

After deploying the packages and cross-compiled examples (`network_acceptance`, `e2e_peer`, `performance-server`) to both hosts, run bidirectional functional, C99, E2E, and TLS/DTLS validation (replacing `<arm64-host>`, `<x86-host>`, IPs, and interfaces with your environment):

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

All four bidirectional suites passed on the physical hosts (covering 0–64 KiB UDP/TCP, FF, unicast/multicast TP events, Fields, Offer expiry and token recovery, C99 typed communication, `P04`/`P07`/`P07m`/`P08m`/`P44m` E2E fault injection and recovery, and strict TLS/DTLS certificate rejection; `--no-capture` is used when a target node lacks `tcpdump`). For throughput and 6-hour soak results see [Performance & Endurance Validation](performance.md#physical-gigabit-link-measurements).

### 2.4 Standard Data Types and Cross-Language E2E Validation
<a id="standard-types-cross-language-validation"></a>

- `cargo test --locked -p someipx-wire -p someipx-codegen`: Verifies `.sidl` / `profiles.toml` / `override.toml` codegen (Rust, C99, and `--cpp-header` zero-dependency C++17 RAII), golden reference vectors, all 12 E2E profiles, and `crates/codegen/tests/differential_fuzz.rs` 3-way (`Rust 2024 == C11 == C++17 -fno-exceptions -fno-rtti` under ASAN+UBSAN with C/C++ heap leak counters) valid + malformed wire byte-stream differential property testing (scalable via `SOMEIPX_CODEGEN_DIFF_SEEDS=30 SOMEIPX_CODEGEN_DIFF_CASES=24`).
- `python3 tests/integration/e2e.py` and `python3 tests/integration/ipv6_secure_e2e_interop.py`: Dual-daemon UDP and same-host E2E validation plus independent Python/OpenSSL peer IPv6 `[::1]` TLS/DTLS + E2E (`P04`/`P04m`/`P07m`) bidirectional interop across Rust and C99 applications.
- `python3 tests/tc8/ets/run_ets.py`: Per-case Rust and C99 ETS checks for standard types and E2E (see [TC8 Validation](tc8.md#running-516-ets-locally)).

### 2.5 Interface-Loss Notification Latency Check

```sh
cargo test --locked -p someipx-daemon --lib controlled_interface_loss_to_sdk_callback -- --nocapture
cargo test --locked -p someipx-daemon --lib interface_down_up_interleaved_with_saturated_single_worker_pools -- --nocapture
```

Verifies the daemon delivers interface-loss and control-state callbacks within milliseconds with zero deadlock even when single-worker business and subscription callback pools are saturated across repeated link down/up transitions (excluding physical link-down and OS reporting time).

---

### 2.6 Local Direct Transport & Cross-Target Checks

- `cargo test --locked -p someipx-ipc --lib rights_`: Tests adjacent frames around descriptor passing, 512 KiB payloads, duplicate/misplaced descriptors, and post-close EOF.
- `python3 tests/integration/direct_rr.py --scenario 1`: Tests local direct RR (zero centralized forwarding, no duplicate outcomes), centralized fallback for ungranted methods, and token invalidation + re-grant across daemon restart (verified on macOS; functional check, not throughput).
- `cargo test --locked -p someipx-runtime --lib -- ff_and_scoped_event token_notifications_are_scoped`: Verifies FF and event direct channels, subscription deduplication, revocation, and publish queue accounting; on macOS also pauses `someipxd` via `SIGSTOP`/`SIGCONT` to verify direct and centralized subscriptions stay isolated.
- Cross-compilation verified on host for Linux ARM64 (IPC, Rust SDK, C SDK) and Windows GNU `x86_64` C SDK DLL; Windows host execution remains pending.

## 3. Scope and Known Limitations
- Local regressions use loopback or Linux virtual network namespaces; dual-host package tests cover IPv4 LANs and do not yet cover multi-NIC automotive ECU switching. On Linux, non-loopback domain and multicast sockets set `SO_BINDTODEVICE` before bind (falling back on `EPERM` on older kernels) and disable `IP_MULTICAST_ALL` / `IPV6_MULTICAST_ALL`. Linux ARM64 (4-core Cortex-A72, Kernel 6.18.60) and Linux `x86_64` (Kernel 7.2) passed `someipx-platform` native unit tests (covering IPv4/IPv6 DSCP, Linux `SO_PRIORITY`, `IP_MULTICAST_TTL`/`IPV6_MULTICAST_HOPS`, kernel `TCP_USER_TIMEOUT` readback, and stateless DTLS cookie flood defense), Linux `@abstract` `NOTIFY_SOCKET` `sd_notify` unit tests, live `someipxd` accepted-socket keepalive timers (`ss -tio`), live SoftHSMv2 2.6.1 + OpenSSL 3.5 `pkcs11-provider 1.0` mTLS (TLS + DTLS) and online certificate reload (`tests/integration/pkcs11_security.py --require-softhsm`), `g++ 14` C++17 (`-fno-exceptions`) & C99 UBSAN checks, and dual-namespace 802.1Q VLAN `tests/integration/multicast_isolation.py`. Note: the tested embedded ARM64 kernel uses a 39-bit user VA space (`CONFIG_ARM64_VA_BITS_39`) where `gcc 14` ASAN's 48-bit mapping aborts at startup; full C99/C++17 ASAN+UBSAN passed on macOS ARM64.
- For SD unicast Session ID wrap validation see [TC8 Validation](tc8.md#22-standalone-sd-session-id-wrap-check).
- All eight coverage-guided `cargo-fuzz` targets (`wire_message`, `wire_sd`, `wire_tp`, `wire_e2e`, `ipc_frame`, `config_toml`, and virtual-clock stateful `runtime_stateful`, `sd_stateful`) completed coverage-guided campaigns on Apple Silicon macOS (nightly `cargo-fuzz` + LLVM ASAN) with zero crashes, panics, or sanitizer findings (verifying per-step and post-drain quota and protocol invariants on the stateful targets); sustained multi-hour / scheduled CI campaigns remain open.

<a id="core-checks"></a>
## 4. Protocol core migration checks

Select the delivery scope from the [migration handoff](../progress.md#core-migration) and verify the [design boundaries](../design.md#protocol-core). The following checks define acceptance. Report only checks actually performed and update commands and paths when moving tests.

### 4.1 First delivery baseline and replay

Prepare the environment as in §1 and run from the repository root. At `0a33f60` on macOS ARM64 the four groups below passed 5, 2, 6 and 1 tests respectively (the SD simulation previously lived in `someipx-transport` and now resides in `someipx-protocol` with 7 tests plus single-seed replay via `SOMEIPX_SIM_REPLAY_SEED`). Repeat on the candidate and confirm each filter selects the intended cases.

```sh
python3 scripts/verify-sd-baseline.py --baseline 0a33f60
cargo test --locked -p someipx-protocol --test sd_stateful_simulation
cargo test --locked -p someipx-runtime --test stateful_simulation
cargo test --locked -p someipx-runtime --lib multi_shard_tests
cargo test --locked -p someipx-daemon --lib response_requires_completed_send_at_reception_not_event_processing
```

- **Stage 0.** Run [scripts/verify-sd-baseline.py](../../../scripts/verify-sd-baseline.py) to export the baseline revision into a temporary directory and verify byte-for-byte SHA-256 trace parity against the working-tree `SdMachine`, while recording baseline and candidate revisions, uncommitted differences, platform, toolchain, seeds and inputs. Retain independent assertions in both simulations. Capture node, monotonic time, operation or registration identity, result and resource changes per observable action. Compare wire bytes, state and causal order, ignoring incidental pointer and thread identities. Allow all legal outcomes for concurrent schedules. Resolve discrepancies against requirements and standards and retain triggering inputs for fixes.
- **Stage 1.** Replay the same input twice in separate processes with fixed ordering for simultaneous events and fixed random samples. Compare packets, notifications, deadlines and resource changes after each step. Separately vary simultaneous event order to explore legal schedules. Cover just before, at and after deadlines, microsecond spacing, overflow, late completions after cancellation and duplicate completion. Print the failing seed and a replayable event sequence. Existing `SOMEIPX_SIM_SEEDS` and `SOMEIPX_SIM_STEPS` control the count of seeds and steps. Provide a separate way to replay one failing seed.
- **Stage 2.** Run SD tests in the protocol crate alone. Use `cargo tree --locked -p someipx-protocol -e normal` and source inspection to verify the [core boundary](../design.md#protocol-core). Trace production callers and `sd_stateful` to the same implementation. Offline tests must run without real sockets, sleeps, a Tokio driver or global time. Count endpoint creation or use a test driver to demonstrate zero SD binds with SD disabled while static event delivery still works.

### 4.2 Required SD interleavings

Cover the required interleavings below with [SD protocol conformance and transmission tests](../../../crates/protocol/src/sd/conformance_tests.rs), [SD driver and socket tests](../../../crates/transport/src/internal_tests/discovery_driver_tests.rs), and [stateful simulation](../../../crates/protocol/tests/sd_stateful_simulation.rs). Check intermediate state and visible actions after each injection as well as the final state.

| Input sequence | Required observations |
|---|---|
| Find during initial wait, then cross repetition and half-cycle boundaries | Verify silence, unicast or multicast, timer resets and zero-cycle behavior |
| Temporary blockage, failure, success and duplicate success on one Session sequence | Failure consumes no ID. Success advances once. Cover unicast, multicast and wrap at 65535 |
| An admitted reply to A fails while B is writable | B progresses. A retains reply order after recovery. Pressure cannot erase an owed reply |
| Block an ACK, stop or expire the registration, resubscribe with identical wire identity and restore writes | Old ACK cannot confirm the replacement or trigger stale initial delivery. Also test valid renewal preserving registration and using current endpoints |
| Peer reboot or lost security association followed by stale events | Old routes, registrations and pending initial values expire. Resubscribe only after required associations recover |
| Multi-entry datagram at the reply capacity boundary followed by recovery | Verify whole-datagram admission, actual ACK/NACK, Session/Reboot and returned quota |
| Dynamic subscription supersedes a static target with matching identity, then ends | Superseded address stays inactive and unrelated static subscriptions continue |

Start each change set with `sh scripts/test.sh --fast`, then test affected crates. After the first migration cover at least the protocol, transport, runtime, daemon and independent peer cases below. Set up OpenSSL as in §1 and complete the debug build before running integration scripts.

```sh
cargo test --locked -p someipx-protocol -p someipx-sim -p someipx-transport -p someipx-runtime -p someipx-daemon
cargo build --workspace --all-targets --locked
python3 scripts/run-integration.py --parallel \
  tests/integration/sd_conformance.py tests/integration/sd_subscription.py \
  tests/integration/sd_ack_resources.py tests/integration/sd_peer_capacity.py \
  tests/integration/sd_identity.py tests/integration/sd_policy.py \
  tests/integration/sd_secure_conditions.py tests/integration/discovery_smoke.py \
  tests/integration/static_events.py tests/integration/discovery_minor.py
```

Build and exercise `sd_stateful` separately using the fuzz procedure above and retain minimized failures. Workspace tests exclude `fuzz`. Search for all callers of migrated entry points, including standalone tests, fuzz targets and examples. Fix any migrated filter selecting zero tests before claiming coverage.

<a id="core-first-results"></a>
#### First-round local results

On macOS ARM64 the comparison with `0a33f60` matched all 36 SD records byte for byte. The five crates in §4.2 passed 411 tests and all ten integration scripts passed. The eight fuzz targets compiled. The `sd_stateful` and `runtime_stateful` runs completed 25,000 and 12,000 inputs respectively without crashes.

Run `cargo test --locked -p someipx-daemon --lib mixed_transport` for the [association cases](../../../crates/daemon/src/internal_tests/event_bridge_tests.rs). In a separate check, generation 10 filtered out A and kept B. Generation 11 took both services and exited before generation 10 refreshed. The refresh restored neither association. The SD reply had TTL 0, then TTL 10 after generation 12 connected and the peer subscribed again. UDP loopback received 32 bytes and the TCP test buffer held 32 bytes. The test controlled TCP task order with test writers. It did not reproduce a physical TCP reconnect.

In 256 three-generation cycles, alternating the order in which the two older tasks refreshed and exited, the tracked task count returned to zero each time. Separately, one writer stayed alive while other tasks registered and removed 256 distinct service keys for the same peer and transport. Its `superseded` set retained 256 keys and was released when the writer dropped. The measurement covered registry objects only. ECU memory use was not measured.

<a id="core-stage-checks"></a>
### 4.3 Acceptance for later stages

For Stage 3 run the following from the repository root after the fast checks in §1. Preserve the Stage 2 association tests and add deterministic tests for each decision moved into the protocol core.

```sh
cargo test --locked -p someipx-protocol -p someipx-runtime -p someipx-daemon
cargo build --workspace --all-targets --locked
python3 scripts/run-integration.py --parallel \
  tests/integration/service_tokens.py tests/integration/mixed_events.py \
  tests/integration/dynamic_field_capacity.py tests/integration/static_field_capacity.py
```

| Stage | Injection and observation | Existing starting points |
|---|---|---|
| 3 | Remove a collaborating provider, race ownership claims, interleave last unsubscribe with a new subscription and deliver a late Setter. Verify ownership, StopOffer, reference counts, initial delivery count and preservation of the previous value on failure | `service_tokens.py`, `mixed_events.py`, `dynamic_field_capacity.py`, `static_field_capacity.py` |
| 4 | Permute early response, write completion, timeout, cancel, revocation and reconnect. Live reachable callers eventually receive one result. Preserve committed results and prevent replay. Cover FF, RR, E2E and direct draining | `application_races.py`, `direct_rr.py --bin-dir target/debug`, `lifecycle_closure.py`, `ipv6_secure_e2e_interop.py` |
| 5 | Drop an ACK between two nodes, reboot, delay old notifications and inject TCP short writes and out-of-order TP. Compare each step with independent expectations and reproduce the same failure after shrinking. Enumerate bounded call termination and cross-shard close schedules, stating model bounds and progress assumptions | Both stateful simulations, `runtime_stateful`, `sd_stateful`, `wire_tp` |
| 6 | Test each charge one below, at and one above its required capacity. Fail after reservation, retain slices, fan out and exit. Reconcile live charges with usage and shard reservations with global leases after each step. Return to idle levels after draining | `runtime_payload_budget_tests`, `application_result_budget_tests`, `full_sessions.py`, `adversarial_flood.py` |
| 7 | Saturate queues on same-thread and cross-thread paths with domains sharing or spanning shards. Disconnect, switch policies, read snapshots and terminate a worker. Check for orphan operations, descriptor leaks, deadlock and unrelated revocation | `multi_shard_tests`, `multi_domain_concurrency.py`, `domain_control.py` |
| 8 | Validate independent peers, physical links and target ECUs under matching configs. Record hardware, duration, errors and resource recovery. Simulated association state cannot validate real handshakes | [Interoperability](interop.md), [TC8](tc8.md), [Performance and endurance](performance.md) |

For stage 7 alternate baseline and candidate runs on the same node and driver for `ipc-reference`, `multi-domain-rr`, `multi-domain-events` and mixed large and small traffic. Verify actual routing, errors, P50/P99, throughput, CPU, RSS, queue and timer lag. Apply paired thresholds where applicable under [performance guide §5](performance.md) and report raw differences and spread elsewhere. Investigate and correct regressions before claiming an improvement.

<a id="core-report"></a>
### 4.4 Delivery and verification

Run the debug regression at cross-module convergence and one full regression on the final tree before commit or merge as in §1. After a failure rerun the affected checks, failed step and remaining steps. For SDK dependency changes verify offline package crate lists, lockfiles, Rust/C/C++ examples, exports and package tests. Run only cross-built artifacts and test scripts on embedded boards.

Include these details in the delivery response and update progress in both languages without creating parallel tracking documents.

1. Baseline, candidate revision or uncommitted scope, stages completed, ownership changes and removed entry points.
2. One production path from actual input to state commit, its simulation entry point, key files and symbols and a replayable boundary case.
3. Actual commands, environment, test counts, results, failure reproduction and untested scope with reasons. Distinguish simulation, real processes, physical networks and target ECUs.
4. Design deviations, resource and performance changes, remaining risks and next steps. Keep affected stages open for duplicate implementations, unowned state, missing replies, duplicate completions, leaked charges or unexplained regressions.
