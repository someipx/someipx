# someipx SDK User Manual

English | [简体中文](../../user/README.md)

Welcome to the someipx User Manual. someipx is an automotive Ethernet SOME/IP communication SDK implemented in Rust, providing AUTOSAR-compliant service-oriented communication for application developers.

The SDK consists of three components:
- **`someipxd` daemon**: A resident background process handling network I/O, Service Discovery (SOME/IP-SD), connection multiplexing, SOME/IP-TP segmentation and reassembly, and TLS/DTLS secure channels.
- **Application libraries (SDK)**: An async/blocking Rust crate (`someipx_sdk`), a C99 library (`someipx_sdk_c`, header `include/someipx.h`), and a zero-dependency header-only C++17 RAII wrapper (`include/someipx.hpp`).
- **`someipxctl` CLI tool**: Local command-line utility for offline configuration validation, live runtime state snapshots, in-memory protocol flight-event dumps, per-stage latency sampling, and (for authorized local UIDs) certificate reload, live log tuning, or per-domain traffic pause/resume.

Application code only declares which services it offers, which handlers it registers, and which events it subscribes to; wire encoding, event loops, and protocol state machines are managed by the SDK and daemon.

---

## Navigation by Task

Choose the guide that matches your current goal:

| Goal | Recommended Guide | Highlights |
| --- | --- | --- |
| **Try end-to-end communication quickly** | [Quick Start](quickstart.md) | Start the daemon, provider, and consumer locally and observe discovery and method calls |
| **Understand the communication model** | [Core Concepts](concepts.md) | Daemon-centric architecture, services/instances, RR vs. FF, field caching, and readiness |
| **Write application code** | [Application API Reference](api.md) | Compilable Rust/C consumer examples, API reference, and callback rules |
| **Configure deployment & network topology** | [Configuration Reference](configuration.md) | Local and cross-ECU templates plus the full TOML schema |
| **Run the daemon & troubleshoot failures** | [Runtime & Troubleshooting](runtime.md) | Startup options, local direct transport, resource limits, symptom-based troubleshooting, and call log tracing |
| **Profile latency & inspect state via CLI** | [someipxctl CLI Reference](cli.md) | Runtime snapshot inspection and microsecond-level `trace` stage sampling |

---

## Build and Installation
<a id="build-and-installation"></a>

After obtaining an SDK delivery package, run all setup and integration commands from the **extracted package root**. Verify that `bin/`, `include/`, `lib/`, and `rust/` are present. The delivery package is not the full source repository and does not include the daemon or C library build projects; use the full source repository and its README when modifying those components.

### Package Layout and Prerequisites

- `bin/` contains prebuilt `someipxd`, `someipxctl`, `someipx-gen`, and the ETS test binary for the target platform.
- `include/someipx.h` provides the C99 API and `include/someipx.hpp` provides the zero-dependency header-only C++17 RAII wrapper (`-fno-exceptions` compatible); `lib/` contains the C shared and static libraries.
- `rust/` is the Rust SDK and codegen workspace, containing `Cargo.toml`, `Cargo.lock`, `crates/`, `vendor/`, and `.cargo/config.toml`.
- `examples/` contains sample configs, C examples, and `.sidl` schemas; `tests/` contains bundled TC8 and interoperability test sources.
- `doc/en/user/` (English) and `doc/user/` (Chinese) contain the User Manual; `doc/en/design.md` and `doc/en/standards.md` (with Chinese counterparts under `doc/`) cover architecture and AUTOSAR standards conformance.

Choose the release package matching your platform (Linux x86-64, Linux ARM64 or macOS ARM64). When built against system OpenSSL, the target machine must provide the `libssl` and `libcrypto` versions linked by `someipxd` (inspect with `otool -L bin/someipxd` on macOS or `readelf -d bin/someipxd` on Linux). When built with `vendored-openssl`, OpenSSL is statically linked into the daemon; Linux GNU packages still require a compatible glibc. Building the Rust examples requires a Rust toolchain and building C examples requires a C compiler; all crate dependencies are vendored in the package, so no network access is needed for Rust builds.

<!-- repository-only:start -->
### Packaging from Source for Another Device
<a id="packaging-from-source-for-another-device"></a>

On a macOS host, install `brew install zig cargo-zigbuild`. On a Linux host, install Zig and run `cargo install --locked cargo-zigbuild`. Run the following commands from the **full source repository root**. First check `uname -m` and `getconf GNU_LIBC_VERSION` on the target Linux device. For example, for an `aarch64` target running glibc 2.31:

```sh
rustup target add aarch64-unknown-linux-gnu
sh scripts/package.sh --zigbuild --vendored-openssl --target aarch64-unknown-linux-gnu.2.31
```

`rustup` takes the target triple without a version suffix; `.2.31` passed to `package.sh` specifies the glibc symbol baseline (not the Linux kernel version). For `x86_64` Linux, replace `aarch64` with `x86_64` in both commands. The first build downloads locked crates and needs `perl` and `make` to build OpenSSL from source. When a glibc suffix is given, the script verifies actual symbol versions of every executable and shared library using `readelf` or `objdump`. To link against the target's system OpenSSL instead, supply target-architecture OpenSSL development libraries and drop `--vendored-openssl` (never link against host libraries).

To compile only the binaries and C libraries without creating a package:

```sh
cargo zigbuild --release --locked --target aarch64-unknown-linux-gnu.2.31 \
  -p someipx-daemon -p someipx-codegen -p someipx-sdk-c --features someipx-daemon/vendored-openssl
```

macOS support covers Apple silicon only. Use the Apple SDK and `aarch64-apple-darwin` without a glibc suffix. For the local host, simply run `sh scripts/package.sh` to use the native toolchain and system OpenSSL. `CARGO_BUILD_TARGET` is also honored, with `--target` taking precedence.

For Windows GNU artifacts, run `rustup target add x86_64-pc-windows-gnu` and pass `--target x86_64-pc-windows-gnu` to the same packaging command.

The script prints the resulting directory, tarball, and checksum file paths. Copy and extract the archive on the target system. Linux and macOS targets can then follow the [Quick Start](quickstart.md); cross-packaging on the build host verifies package contents and offline Rust SDK compilation only.
<!-- repository-only:end -->

Windows GNU C artifacts consist of `someipx_sdk_c.dll`, the GNU import library `libsomeipx_sdk_c.dll.a`, and the static library `libsomeipx_sdk_c.a`. Applications linked against the DLL must locate it at runtime (for example, next to the executable). Windows named-pipe IPC is not yet implemented, so the daemon reports local IPC as unavailable. The runtime steps below apply to Linux and macOS.

QNX is Tier 3: it requires the vendor QNX SDP, matching toolchain, and target libraries, and does not use the Zig packaging command above.

### Building and Running Bundled Rust Examples

Enter `rust/` before invoking Cargo so Cargo loads the offline vendor configuration in that directory (passing `--manifest-path rust/Cargo.toml` alone does not load `rust/.cargo/config.toml`):

```sh
(cd rust && cargo build --locked --offline -p someipx-sdk --example application_provider --example application_consumer)
```

Built example binaries are placed under `rust/target/debug/examples/`. Return to the package root and run them as shown in the [Quick Start](quickstart.md). To run the Rust SDK workspace test suite:

```sh
(cd rust && cargo test --locked --offline --workspace)
```

### Integrating into Your Rust Project
<a id="integrating-into-your-rust-project"></a>

Reference the extracted SDK crate by absolute path in your application's `Cargo.toml`:

```toml
[dependencies]
someipx-sdk = { path = "/absolute/path/to/sdk/rust/crates/sdk-rs" }
```

The [complete consumer example](api.md#complete-consumer-example) uses blocking connect and non-blocking callbacks and requires only this single direct dependency. Add Tokio dependencies and features if your application uses the async entry points.

External projects do not inherit the SDK workspace's Cargo configuration automatically. To build offline against the bundled vendor directory, add source replacement to your **application's** `.cargo/config.toml` using the actual extracted path:

```toml
[source.crates-io]
replace-with = "sdk-vendor"

[source.sdk-vendor]
directory = "/absolute/path/to/sdk/rust/vendor"
```

Then run `cargo build --offline` in your application directory. Any additional crates or features used by your application must also be present in that vendor directory. Maintain your own generated `Cargo.lock` and add `--locked` for subsequent builds.

### Integrating into a C/C++ Project
<a id="integrating-into-a-cc-project"></a>

From the package root, compile your source file `my_app.c` into a temporary output path. Embedding the absolute library path via `-rpath` allows the binary to locate the SDK shared library from any working directory:

```sh
SDK_DIR="$(pwd)"
cc -std=c99 -pthread -I"$SDK_DIR/include" my_app.c \
  -L"$SDK_DIR/lib" -lsomeipx_sdk_c -Wl,-rpath,"$SDK_DIR/lib" \
  -o /tmp/my-app
```

You can start from the [complete C example](api.md#complete-c-example). Some bundled C test harnesses use C11 atomics and require `-std=c11`. The shared library is `libsomeipx_sdk_c.dylib` on macOS or `libsomeipx_sdk_c.so` on Linux; for static linking, pass `lib/libsomeipx_sdk_c.a` along with any platform system libraries it requires.

In C++17 projects, include `include/someipx.hpp` directly (header-only RAII over the C99 ABI, zero external dependencies, compatible with `-fno-exceptions`), and optionally pair it with zero-dependency C++17 RAII data-type headers emitted by `bin/someipx-gen --cpp-header` (such as `examples/idl/generated/vehicle.hpp`, additionally compatible with `-fno-rtti`; see `examples/cpp_typed_codec_probe.cpp`):

```sh
SDK_DIR="$(pwd)"
c++ -std=c++17 -fno-exceptions -pthread -I"$SDK_DIR/include" examples/cpp_application_probe.cpp \
  -L"$SDK_DIR/lib" -lsomeipx_sdk_c -Wl,-rpath,"$SDK_DIR/lib" \
  -o /tmp/cpp-app
```

#### Integrating with CMake and `pkg-config`

The SDK package ships fully relocatable build descriptors under `lib/cmake/someipx/` and `lib/pkgconfig/` (computed from relative paths with no build-host paths embedded):
- **CMake**: Pass `-DCMAKE_PREFIX_PATH="$SDK_DIR"` and call `find_package(someipx CONFIG REQUIRED)` to link the shared target `someipx::sdk_c` or the static target `someipx::sdk_c_static` (with include paths and platform static link libraries configured automatically):

```cmake
find_package(someipx CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE someipx::sdk_c)
# For static linking: target_link_libraries(my_app PRIVATE someipx::sdk_c_static)
```

- **`pkg-config`**: Set `PKG_CONFIG_PATH="$SDK_DIR/lib/pkgconfig"` and query `pkg-config --cflags --libs someipx` (add `--static` for static linking with `Libs.private`).

Because the CMake and `pkg-config` descriptors are relocatable, moving the unpacked SDK directory requires no edits to those files; if you embedded an absolute `-rpath` manually, relink or update the runtime library search path. Relative configuration file paths are resolved against the process working directory; use absolute paths on target deployments.
