# 本机回归与 SDK 接口验证

[English](../en/validation/local.md) | 简体中文

本文档说明 someipx 的本机自动化回归入口、运行前提、交叉构建与双机功能验证方法。

---

## 1. 完整本机回归

在仓库根目录执行主回归脚本：

```sh
# 日常快速检查（格式、接口/词表、Clippy 与文档）
sh scripts/test.sh --fast

# 完整调试回归（跳过 Release 构建）
sh scripts/test.sh --no-release

# 提交前 / CI 完整回归（含 Release 构建；debug 为 line-tables-only，按需可用 CARGO_PROFILE_RELEASE_DEBUG=2）
sh scripts/test.sh
```

脚本按顺序执行以下检查（任一项失败即退出）：
1. **格式、接口与静态检查**：`cargo fmt --all --check`、`scripts/check-current-api.py`（禁止历史兼容 API）、`scripts/check-protocol-vocabulary.py` 与 `cargo clippy --workspace --locked --all-targets -- -D warnings`（放在构建和测试之前，几秒内拦掉编译与告警问题）。
2. **测试工具自测**：TC8 Server、ETS、互操作、性能、打包与双机运行器的 Python 单元测试。
3. **Workspace 单元与 ETS 测试**：`cargo test --workspace --locked`、`tests/tc8/ets/run_ets.py` 与 `network_acceptance`。
4. **Release 构建**：`cargo build --workspace --release --locked`。
5. **本地端到端与安全集成测试**：遍历 `tests/integration/` 下注册的全部 51 个脚本（含 `lifecycle_closure.py`、`ipv6_secure_e2e_interop.py`、`adversarial_flood.py`、`loopback_business.py` 和 `async_load.py`）以及 `crates/platform/tests/verify_secure_daemon.py`。
6. **C/C++ SDK 与文档校验**：`sh scripts/test-c-application.sh`（覆盖 C99、`-std=c++17 -fno-exceptions` 应用 API 与 `-std=c++17 -fno-exceptions -fno-rtti` 类型编解码跨语言互通）与 `python3 scripts/check-docs.py`。

### 运行环境与前提
- **支持平台**：macOS（arm64）与 Linux（x86_64 / aarch64）；Windows 与 QNX 尚未纳入本机完整回归。
- **工具链与依赖**：Rust 1.85+、C99 编译器（`clang` 或 `gcc`）、OpenSSL 3.x（必要时通过 `OPENSSL_DIR` / `OPENSSL_CLI` 指定路径）、`pkg-config`、Python 3.9+。
- **Linux IPv6 组播测试**：需要 `unshare`、`ip`、内核 `dummy` 接口及非特权用户命名空间；脚本在隔离网络命名空间内创建临时网卡，不修改宿主机网络。

---

## 2. 分类验证与覆盖范围

### 2.1 协议与核心运行时单元测试
- **`crates/wire`**：SOME/IP 与 SD 编解码、标准类型序列化、E2E 12 种 Profile 标准测试向量与损坏恢复、TP 分片与乱序重组。
- **`crates/ipc` & `crates/config`**：控制/数据双通道隔离、多槽大帧复用与字节上限、严格 TOML 合并冲突拒绝与端口预留。
- **`crates/protocol`、`crates/sim`、`crates/transport`、`crates/runtime` & `crates/daemon`**：不依赖操作系统的 SOME/IP-SD 协议内核一致性测试（`crates/protocol/src/sd/conformance_tests.rs`）与真实套接字驱动/故障注入测试（`crates/transport/src/internal_tests/discovery_driver_tests.rs`）、按域状态分片（`multi_shard_tests`）、虚拟单调时钟有状态状态机不变量仿真（基于 `crates/sim`：`crates/runtime/tests/stateful_simulation.rs` 覆盖 4 分片 `Runtime` 协同提供、直连授权/撤销、跨分片调用与 `ShardedQuota` 精确字节守恒；`crates/protocol/tests/sd_stateful_simulation.rs` 覆盖 SOME/IP-SD 三阶段时序、`Session ID` `1..=65535 -> 1` 回绕与重启恢复、发送受阻/失败/重复完成及 1024 逻辑对端容量上限保护）、嵌入式 `DaemonBuilder` 生命周期与 `Authorizer` 权限收紧测试（`crates/daemon/src/internal_tests/lifecycle_closure_tests.rs`）、会话清理、迟到响应隔离与请求唯一结果。
- **`crates/sdk-rs` & `crates/sdk-c`**：异步/阻塞 API、对称的方法与已订阅事件路径查询（`method_path` / `event_path`、`sx_app_method_path` / `sx_app_event_path`、`ServiceToken::event_path`）、C99 ABI 40 个导出符号与头文件一致性、回调通道隔离及退出清理。

在本机执行以下测试，检查 TP 容量计费与已连接 UDP 的就绪条件。

```sh
cargo test --locked -p someipx-wire --lib tp::resource_tests
cargo test --locked -p someipx-daemon --lib udp_registration
```

在 128 KiB 预算下先完成一条 64 KiB 消息，再让四个对端各发送一个首片。第一个缓冲区预留 65,536 字节，其余三个各预留 1,392 字节。加上四份 128 字节管理开销，合计 70,224 字节。逐个核对缓冲区容量与计费，确认超时后归零。Unix 测试先让工作线程拒绝接收任务，再用已停止的 I/O 驱动触发本地注册失败。确认连接报告失败后，在可用驱动上重试并接收回环响应。其他用例覆盖接收线程返回错误、确认通道关闭和等待超时。

#### 出站 UDP 分流发送路径与本机对比

```sh
cargo test --locked -p someipx-transport --lib datagram
cargo test --locked -p someipx-daemon --lib outbound::tests
RUSTFLAGS="-D warnings" cargo zigbuild --locked --target aarch64-unknown-linux-gnu.2.31 --features someipx-daemon/vendored-openssl -p someipx-transport -p someipx-daemon --tests
```

上述单元测试（通过仅在测试构建启用的路径计数区分直接发送、排队发送与批量发送，不增加正式版本开销）在 macOS ARM64 上验证了本地关联与分流关联的小包直接发送、建连注册成功后因发送线程延后恢复导致请求过期的 RR/FF 零发包超时拦截（`offloaded_udp_expired_request_after_registration_does_not_direct_send`，且后续未过期请求继续走直接发送）、等待套接字可写期间请求过期的本地/分流句柄与 RR/FF 端到端零发包超时拦截（`udp_expired_while_waiting_writable_does_not_transmit_and_keeps_connection_alive`，且共享连接保持存活并继续服务后续请求）、队列积压 FIFO 保序、套接字 `WouldBlock` 延迟注册仅可写 `AsyncFd` 及无重复恢复、部分批量发送与 `WouldBlock` / 错误 / 24 片边界让出、跨线程快速请求响应不误弃、分流关联 `tp_separation_time_us` 节流、以及故障重建与 Session ID 回绕隔离（释放测试侧旧句柄后验证隔离期间端口不可绑定、完全空闲下隔离期满无需新通信即可自动释放并重新绑定）；Linux 专属 `sendmmsg(2)` 测试（`linux_try_send_segments_batches_connected_std_udp_socket` 与 `linux_offloaded_udp_large_tp_request_uses_real_sendmmsg_batch`）以及分流发送路径单测已通过 `aarch64-unknown-linux-gnu.2.31` 零告警交叉编译，并在 Linux ARM64 与 Linux x86_64 物理节点实跑通过。

在 macOS ARM64（Release 构建、`someipxd --workers 4`、回环 `lo0`、优化前后交替 5 轮取中位数，单客户端 C SDK 驱动独立原生 UDP 对端）测得结果如下（零丢包、零超时；macOS 无 `sendmmsg(2)`，64 KiB TP 每条仍执行 48 次 `send(2)` 系统调用）：

| 场景 | 优化前 P50 / P99 / P99.9 (µs) | 优化后 P50 / P99 / P99.9 (µs) | 优化前吞吐 (calls/s) | 优化后吞吐 (calls/s) | 发送数据报/轮 |
| --- | --- | --- | --- | --- | --- |
| 本地关联 64 B UDP RR（5,000 次） | 64.0 / 141.0 / 173.0 | 65.0 / 144.0 / 193.0 | 13,764 | 13,630 | 5,000 |
| 分流关联 64 B UDP RR（5,000 次） | 70.0 / 149.0 / 193.0 | 71.0 / 158.0 / 212.0 | 12,664 | 12,516 | 5,000 |
| 分流关联 64 KiB UDP TP RR（400 次） | 326.0 / 498.0 / 558.0 | 315.0 / 482.0 / 514.0 | 3,050 | 3,113 | 19,200 |
| 100 Hz × 64 KiB Event 并发分流 64 B RR（3,000 次） | 71.0 / 166.0 / 247.0 | 70.0 / 162.0 / 205.0 | 12,378 | 12,577 | 3,000（事件 150/150 零丢失） |

整轮守护进程 CPU 时间中位数由 0.601 s（44.4%）降至 0.598 s（44.1%），并发事件场景的 P99.9 由 247.0 µs 降至 205.0 µs。Linux 系统调用次数及 16 路订阅并发时的有线 RR 延迟见[物理节点 UDP 对比](performance.md#udp-send-mixed)。

离线解码器与 12 种 E2E Profile 变异测试（默认各 8,192 轮，可通过环境变量加压）、虚拟单调时钟有状态协议仿真（支持 `SOMEIPX_SIM_SEEDS` / `SOMEIPX_SIM_STEPS` 扩展规模），以及基于 `cargo-fuzz`（libFuzzer）的 8 个覆盖率引导模糊测试目标（位于独立 `fuzz/` 工程，不污染根工作区 `Cargo.lock`）：

```sh
cargo test --offline --locked -p someipx-runtime --test decoder_properties
SOMEIPX_DECODER_EXTRA_ROUNDS=65536 cargo test --offline --locked -p someipx-runtime --test decoder_properties
cargo test --locked -p someipx-runtime --test stateful_simulation -p someipx-protocol --test sd_stateful_simulation
SOMEIPX_SIM_SEEDS=300 SOMEIPX_SIM_STEPS=500 cargo test --release --locked -p someipx-runtime --test stateful_simulation -p someipx-protocol --test sd_stateful_simulation
cargo test --offline --locked -p someipx-wire foundation_examples_and_corruption
cargo test --offline --locked -p someipx-wire deterministic_mutation_fuzz_all_12_e2e_profiles_never_panics

# 覆盖率引导模糊测试（需安装 nightly 工具链与 cargo-fuzz，从仓库根目录运行）
# 可选目标：wire_message | wire_sd | wire_tp | wire_e2e | ipc_frame | config_toml | runtime_stateful | sd_stateful
cargo +nightly fuzz run wire_message -- -max_total_time=60
cargo +nightly fuzz run runtime_stateful -- -max_len=256 -runs=12000
cargo +nightly fuzz run sd_stateful -- -max_len=256 -runs=25000
```

ETS Session ID 回绕自测在接收端清空旧组播报文后才发送初始 Offer。本机直连事件测试等待两条订阅均进入 `Active` 后再核对首次发布，避免把订阅建立期间的报文当成已生效后的通知。

### 2.2 本地端到端与故障注入（`tests/integration/`）
<a id="22-本地端到端与故障注入testsintegration"></a>

主回归脚本覆盖的关键场景包括：
- **服务发现与订阅**（`discovery_minor.py`、`sd_subscription.py`、`static_events.py`）：版本筛选、TTL 转换、丢 ACK 重试与迟到恢复、共享事件组退订与容量隔离。
- **TP 重组超时**（`tp_timeout.py`）：验证不同超时配置（80 / 800 / 2400 ms）下的回收与正常重组。
- **并发与容量边界**（`application_races.py`、`multi_domain_concurrency.py`、`full_sessions.py`、`loopback_business.py`）：多网络域并发集中 RR/事件与单应用跨双域取消/断开及单域暂停隔离、128 在途上限、128 满会话下诊断 CLI 仍可用、多应用并发交错与退出资源归零。异常输入并发见[性能与混合负载验证](performance.md#网络异常输入与正常业务并发)。
- **生命周期、直连混合扇出与恢复闭环**（`lifecycle_health.py`、`lifecycle_closure.py`）：守护进程被强制终止（`SIGKILL`）并重启后多提供端并发抢占同一 Method 的唯一获胜仲裁与重启前延迟回复隔离；单提供端同时向本机 `socketpair` 直连、本机集中与远端 SOME/IP-SD UDP/TCP 订阅者发布 E2E `P04` 与多段 UDP TP 事件及跨进程并发撤权；重启后收紧 `Authorizer` / `authorize_direct` 的失败关闭对账、双端不同顺序恢复、单线程回调池阻塞期间域暂停/恢复交错及退出后 `someipxctl status` 资源归零。
- **安全、对抗洪泛与独立对端 IPv6+TLS/DTLS+E2E 互通**（`certificate_matrix.py`、`slow_handshake.py`、`sd_secure_conditions.py`、`security_production.py`、`pkcs11_security.py`、`input_defense.py`、`adversarial_flood.py`、`ipv6_secure_e2e_interop.py`、`log_storage_failure.py`）：TLS/DTLS 证书校验（过期、吊销、非信任 CA、主体不符）、无状态 DTLS Cookie 交换与慢握手取消、在线证书重载、PKCS#11 配置校验（在已安装 SoftHSMv2 与 OpenSSL 3 `pkcs11` Provider 的主机上自动执行实时 TLS/DTLS 双向握手与重载，加 `--require-softhsm` 强制要求实跑）、高密度乱序/重叠/超大偏移 UDP TP 分片洪泛 + 无 Cookie/伪造 Cookie DTLS 与慢握手风暴 + 畸形 SD/SOME/IP 报文同正常 UDP/TCP/TLS/DTLS 四模式流量并发（`adversarial_flood.py`）、零 `someipx` 代码依赖的独立 Python + OpenSSL 对端在 IPv6 `[::1]` TLS/DTLS 上结合 E2E `P04`（含 8 字节 SOME/IP 报文头前缀保护）及 `P04m`/`P07m` 与 Rust/C99 应用双向互通和篡改恢复（`ipv6_secure_e2e_interop.py`），以及日志存储满隔离。

#### 业务套接字缓冲区
<a id="业务套接字缓冲区"></a>

按域配置 UDP/TCP/TLS/DTLS 收发缓冲区请求值时，可运行以下专项检查验证平台设置、配置校验与端点重载隔离。

`network_smoke.py` 将状态中的 UDP 缓冲区与独立套接字的回读值比较，安全通信脚本核对 DTLS 自定义请求值。Linux 守护进程单元测试检查发送缓冲受限标志，将回环接收缓冲区设为 4096 字节，连续发送 128 个 1024 字节数据报且不读取，检查丢包计数增长，再关闭并重新绑定同一地址，确认计数隔离。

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

Linux ARM64 虚拟机（内核 7.0.14）通过了回环接收队列溢出与套接字重建测试。macOS ARM64 通过了 IPv4 状态查询以及 IPv6 单播、组播和 DTLS 测试。这些测试未测量物理链路丢包率或目标 ECU 吞吐量。

### 2.3 C SDK 与发布交付包验证
<a id="23-c-sdk-与发布交付包验证"></a>

- **C / C++17 SDK 回归与内存消毒门禁**：
  - `sh scripts/test-c-application.sh` 核对全部 40 个导出符号与公开头文件一致（`python3 scripts/check-c-exports.py`），编译并运行 C99 示例（`c_discovery_probe.c`、`c_application_probe.c`、`c_api_contract_probe.c`、`c_typed_codec_probe.c`、`c_e2e_probe.c`）、`-std=c++17 -fno-exceptions` 下的 `examples/cpp_application_probe.cpp`，以及 `-std=c++17 -fno-exceptions -fno-rtti` 下的 `examples/cpp_typed_codec_probe.cpp`（含 C99 提供端与 C++17 消费端跨语言实时互通）；
  - `sh scripts/test-c-sanitizers.sh` 使用 `-fsanitize=address,undefined -fno-omit-frame-pointer` 对上述全部 7 个 C99 与 C++17 验证程序（含 `c_embed_hooks_probe.c` 与 `cpp_typed_codec_probe.cpp`）针对真实运行的 `someipxd` 执行 AddressSanitizer 与 UndefinedBehaviorSanitizer 检查。
- **交付包构建与离线自测**：

```sh
sh scripts/package.sh
# 解压后验证包内 Rust SDK 离线测试
(cd rust && cargo test --locked --offline --workspace)
```

打包脚本仅收录源码、头文件、二进制、随包离线依赖（`rust/vendor/`）和固定测试输入，排除抓包、日志与 macOS 扩展属性，并在空 Cargo 缓存下解压验证 Rust/C 手册示例、代码生成和 ETS 子集。

#### 在 GitHub Actions 发布 SDK

[主 CI](../../.github/workflows/ci.yml)运行 Linux x86-64、Linux ARM64 回归和 Windows 核心检查。[macOS CI](../../.github/workflows/ci-macos.yml)独立运行，同一分支或 PR 有新提交时取消旧的 Mac 回归。PR 运行调试回归，推送到 `main` 后运行含 Release 模式编译的完整回归。日常检查包含打包脚本单元测试，不生成 SDK 压缩包。

PR 还会在 Linux x86-64 节点上独立运行 [Release 构建的 IPC 性能配对比较](performance.md#ipc-regression)。

手动运行 **Release** 时，[打包工作流](../../.github/workflows/package.yml)先并行构建 Linux x86-64 和 Linux ARM64 两个包。Linux GNU 使用 Zig 指定 glibc 2.31 基线并检查符号版本。单独运行 **SDK package** 可交叉验证 Windows GNU 包，该包只做解包与离线编译检查。

每个平台先用 `sh scripts/package.sh --build-only` 生成归档和校验文件。构建缓存按目标分开。macOS 在同一任务中验证归档，通过后才上传，避免再次排队。若验证失败，重跑该任务会重新构建。Linux 在另一个同架构运行器上下载并验证归档，重跑验证任务可复用原包。

本仓库的 macOS CI 和 macOS Release 使用 `macos-26`。如果唯一失败的任务未获得 Mac、没有执行任何步骤，且 GitHub 明确提示容量不足，[自动重试工作流](../../.github/workflows/retry-macos.yml)会在原运行中重试该任务及其后续任务，最多两次。手动取消、编译或测试失败不会触发重试。

各平台都用 `sh scripts/test-package.sh TARGET ARCHIVE` 核对 SHA-256 并在空 Cargo 缓存下离线测试。包内示例复用解包测试的编译结果，外部工程仍独立构建。编解码测试会主动占用一个 UDP 端口，验证首次挂载遇到端口冲突时能更换端口，其他配置错误立即失败。

1. 打开 **Actions → Release → Run workflow**，选择 `main`，填写与全部 crate 版本一致的 `release_tag`。默认勾选 `dry_run`，可用现有版本号验证流程，不写入标签或 Release。
2. [Linux 发布工作流](../../.github/workflows/release.yml)只检查本仓库 `main` 同一提交的主 CI。运行中则等待，失败或取消则停止，找不到时先补跑。两个 Linux 包验证通过后，每个压缩包生成独立的 `.sha256` 文件。
3. 正式发布前确认提交和版本号，取消勾选 `dry_run`。工作流上传两个 Linux 包和对应校验文件，核对草稿附件摘要后公开。已有标签不会被覆盖。若上传失败，核对并清理本次未发布的草稿后再重跑失败任务。
4. Linux 流程自动启动独立的 [macOS Release](../../.github/workflows/release-macos.yml)，不等待 Mac。只校验时两边都跳过发布，若派发时 `main` 已改变则停止 Mac 校验。正式发布时 Mac 使用原标签，核对提交和 Release ID 后补传归档和校验文件。仓库需允许向已发布的版本添加附件。
5. 若派发失败，只重跑派发任务。Mac 构建或补传失败时，在 macOS Release 中重跑失败任务。已存在的同名文件摘要一致时跳过，不一致时停止。Linux 附件保持不变。

#### 从开发机交叉编译与检查跨目标交付包
<a id="从-macos-检查跨目标交付包"></a>

面向资源受限的嵌入式 Linux 目标（如 ARM64 开发板或车规节点），**一律在开发机上通过 `cargo zigbuild` 交叉编译二进制、测试示例或交付包后再同步到目标机运行**，不在嵌入式 Linux 目标机上执行全仓 `cargo build` / `clippy` / `cargo-fuzz`（仅在需要动态链接目标机系统模块如 OpenSSL 3 `pkcs11-provider` 且缺少本地 sysroot 时，才在目标机执行最小单包构建）：

```sh
sh scripts/package.sh --zigbuild --vendored-openssl --target aarch64-unknown-linux-gnu.2.31
sh scripts/package.sh --zigbuild --vendored-openssl --target x86_64-unknown-linux-gnu.2.31

# 仅交叉编译测试二进制后拷贝到目标机执行（不打包）
cargo zigbuild --locked --target aarch64-unknown-linux-gnu.2.31 --features someipx-daemon/vendored-openssl \
  --no-run -p someipx-platform -p someipx-daemon
```

已验证状态：
- **Linux（x86_64 / aarch64，glibc 2.31 基线）**：守护进程静态链接内置 OpenSSL 3.x，ELF 最高符号版本不超过 `GLIBC_2.30`，已在 Linux x86_64 与 aarch64 物理双机上运行通过离线包检查、E2E、TLS/DTLS、C99 验证程序及 ETS。
- **macOS（arm64）**：动态库使用 `@rpath/libsomeipx_sdk_c.dylib`，已完成本机运行验证。
- **Windows（`x86_64-pc-windows-gnu`）**：已完成工具链编译、C DLL/导入库链接和离线检查，未在 Windows 实机运行（本地 IPC 后端尚未实现）。QNX 尚无厂商 SDP，未构建。

#### Linux ARM64 与 x86_64 物理有线双机
<a id="物理有线双机验证"></a>

物理双机测试使用两台千兆有线直连的 Linux 主机（MTU 1500），控制机仅通过 SSH 启停和收集数据，业务流量直接走物理网卡：

| 角色 | 参考硬件与内核规格 | 业务接口示例 |
| --- | --- | --- |
| ARM64 节点 | 4 核 Cortex-A72（`aarch64`，3.7 GiB RAM），Linux 内核 6.18 | `eth0`（千兆有线） |
| x86_64 节点 | 6 核 12 线程 x86_64（13 GiB RAM），Linux 内核 7.2 | `eth1`（千兆有线） |

在两端部署交付包及交叉编译的测试示例（`network_acceptance`、`e2e_peer`、`performance-server`）后，执行全功能、C99、E2E 与 TLS/DTLS 双向验证（将命令中的 `<arm64-host>`、`<x86-host>` 及地址/接口替换为实际环境值）：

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

以上四类双向测试在物理双机上均已通过（涵盖 0–64 KiB UDP/TCP、FF、单播/组播 TP 事件、Field、Offer 过期与令牌恢复、C99 结构化通信、P04/P07/P07m/P08m/P44m E2E 注入与恢复，以及 TLS/DTLS 严格证书拒收）；目标节点未安装 `tcpdump` 时使用 `--no-capture`。性能与 6 小时持续通信见[性能与持续通信验证](performance.md#物理有线链路测量)。

### 2.4 标准数据类型与 E2E 跨语言验证
<a id="标准数据类型的跨语言验证"></a>

- `cargo test --locked -p someipx-wire -p someipx-codegen`：验证 `.sidl` / `profiles.toml` / `override.toml` 代码生成（Rust、C99 与 `--cpp-header` 零依赖 C++17 RAII）、黄金参考向量与 12 种 E2E Profile 标准测试向量与损坏恢复，并运行 `crates/codegen/tests/differential_fuzz.rs` 三语言（Rust 2024、C11 ASAN+UBSAN、C++17 `-fno-exceptions -fno-rtti` ASAN+UBSAN + 堆分配泄漏计数）有效与畸形字节流差分属性测试（可通过 `SOMEIPX_CODEGEN_DIFF_SEEDS=30 SOMEIPX_CODEGEN_DIFF_CASES=24` 扩展压力规模）。
- `python3 tests/integration/e2e.py` 与 `python3 tests/integration/ipv6_secure_e2e_interop.py`：双守护进程跨 UDP 与同机 E2E 端到端校验，以及独立 Python/OpenSSL 对端跨 IPv6 `[::1]` TLS/DTLS + E2E（`P04`/`P04m`/`P07m`）与 Rust/C99 应用双向互通校验。
- `python3 tests/tc8/ets/run_ets.py`：Rust 与 C99 跨语言标准类型与 E2E ETS 逐项校验（见 [TC8 测试文档](tc8.md#在本机运行-516-ets)）。

### 2.5 接口不可用通知延迟检查

```sh
cargo test --locked -p someipx-daemon --lib controlled_interface_loss_to_sdk_callback -- --nocapture
cargo test --locked -p someipx-daemon --lib interface_down_up_interleaved_with_saturated_single_worker_pools -- --nocapture
```

验证守护进程在单线程业务与订阅回调池同时满载阻塞、且多次物理/虚拟接口上下线与控制断连交错时，仍可在毫秒级内将状态变更通知应用回调且零死锁（不含物理网卡断链及操作系统上报耗时）。

---

### 2.6 本机直连与跨目标检查

- `cargo test --locked -p someipx-ipc --lib rights_`：验证描述符传递的相邻帧、512 KiB 载荷、重复或位置错误描述符以及关闭后的文件结束信号。
- `python3 tests/integration/direct_rr.py --scenario 1`：验证本机直连请求响应（零集中转发、无重复结果）、未授权方法走集中路径，以及守护进程终止与重启后的令牌失效与重新授权（macOS 已通过，功能验证不测吞吐量）。
- `cargo test --locked -p someipx-runtime --lib -- ff_and_scoped_event token_notifications_are_scoped`：验证单向方法和事件直连、订阅去重、授权撤销与网络发布队列计数；macOS 上另通过 `SIGSTOP`/`SIGCONT` 暂停守护进程验证直连与集中订阅互不干扰。
- 开发机已完成 Linux ARM64（IPC、Rust SDK 和 C SDK）交叉编译检查与 Windows GNU x86_64 C SDK DLL 交叉链接；Windows 目标机尚未实际运行。

## 3. 适用范围与已知限制
- 完整本机回归使用回环或 Linux 虚拟网络命名空间；双机交付包测试覆盖 IPv4 局域网，尚未覆盖车载多物理网卡切换或车规 ECU 部署。Linux 上除回环接口 `lo` 外的域套接字与组播套接字已在绑定前设置 `SO_BINDTODEVICE`（旧内核遇 `EPERM` 时退回常规绑定）并禁用 `IP_MULTICAST_ALL` / `IPV6_MULTICAST_ALL`。已在 Linux ARM64（4 核 Cortex-A72，内核 6.18.60）与 Linux x86_64（内核 7.2）通过 `someipx-platform` 原生单元测试（含 IPv4/IPv6 DSCP、Linux `SO_PRIORITY`、`IP_MULTICAST_TTL`/`IPV6_MULTICAST_HOPS`、`TCP_USER_TIMEOUT` 内核回读与无状态 DTLS Cookie 洪泛单测）、Linux `@abstract` `NOTIFY_SOCKET` `sd_notify` 单测、`someipxd` 接收套接字 `ss -tio` 保活计时核验、SoftHSMv2 2.6.1 + OpenSSL 3.5 `pkcs11-provider 1.0` 实时 TLS/DTLS 双向握手与在线证书重载（`tests/integration/pkcs11_security.py --require-softhsm`）、`g++ 14` C++17 (`-fno-exceptions`) 与 C99 UBSAN 检查，以及双网络命名空间 802.1Q VLAN `tests/integration/multicast_isolation.py`。注：受测嵌入式 ARM64 内核配置为 39 位用户虚拟地址空间（`CONFIG_ARM64_VA_BITS_39`），`gcc 14` ASAN 默认 48 位映射无法启动，完整 C99/C++17 ASAN+UBSAN 已在 macOS ARM64 通过。
- SD 单播 Session ID 回绕验证见 [TC8 测试](tc8.md#22-单独复测-sd-session-id-回绕)。
- `fuzz/` 下全部 8 个 `cargo-fuzz` 目标（`wire_message`、`wire_sd`、`wire_tp`、`wire_e2e`、`ipc_frame`、`config_toml` 及虚拟时钟有状态目标 `runtime_stateful`、`sd_stateful`）均已在 Apple Silicon macOS（nightly `cargo-fuzz` + LLVM ASAN）完成覆盖率引导搜索（零崩溃/零恐慌/零内存错误，有状态目标每步与排空后均校验分片配额与协议不变量）；持续多小时语料积累与 CI 定时运行仍待接入。

<a id="core-checks"></a>
## 4. 协议内核重构验证

按[实施交接](../progress.md#core-migration)选择本轮范围，对照[设计边界](../design.md#protocol-core)。以下是验收方法。每次修改后只报告实际执行的检查，新增或迁移测试时同步更新命令和路径。

### 4.1 首轮基线与重放

在仓库根目录按 §1 准备环境。以下四组测试在 `0a33f60` 的 macOS ARM64 环境分别通过 5、2、6、1 个用例（迁移前 SD 仿真位于 `someipx-transport`，现已迁入 `someipx-protocol` 并扩展至 7 个用例，支持通过 `SOMEIPX_SIM_REPLAY_SEED` 单种子确定性重放）。对候选实现重新执行，确认筛选器确实选中目标测试。

```sh
python3 scripts/verify-sd-baseline.py --baseline 0a33f60
cargo test --locked -p someipx-protocol --test sd_stateful_simulation
cargo test --locked -p someipx-runtime --test stateful_simulation
cargo test --locked -p someipx-runtime --lib multi_shard_tests
cargo test --locked -p someipx-daemon --lib response_requires_completed_send_at_reception_not_event_processing
```

- **阶段 0。** 通过 [scripts/verify-sd-baseline.py](../../scripts/verify-sd-baseline.py) 在临时目录从基准提交导出旧实现并与当前工作区 `SdMachine` 执行逐字节 SHA-256 轨迹对照（同时记录基准与候选提交、未提交差异、平台、工具链、种子和输入）。沿用两套仿真的独立断言，为每个可观察动作记录节点、单调时间、操作或注册身份、结果和资源变化。对比报文字节、状态与因果顺序，排除指针、线程号等偶然差异。对协议允许的交错验证合法结果集合。发现偏差先核对需求和标准，给修复保留能触发原问题的输入。
- **阶段 1。** 同一输入在独立进程重放两次，固定同刻事件顺序和随机抽样，逐步核对发包、通知、截止时间及资源变化。变换同刻事件顺序另测合法交错。覆盖截止时间前、相等、之后，微秒间隔、时间溢出、取消后到达和重复完成。失败时输出实际种子与可直接重放的事件序列。两个测试现有的 `SOMEIPX_SIM_SEEDS` 和 `SOMEIPX_SIM_STEPS` 分别控制种子数量和步数，不能代替指定失败种子的重放入口。
- **阶段 2。** 在协议 crate 独立运行 SD 测试，用 `cargo tree --locked -p someipx-protocol -e normal` 和源代码检查确认[内核边界](../design.md#protocol-core)。检查生产调用链和 `sd_stateful` 均进入同一实现。离线测试不得依赖真实 Socket、睡眠、Tokio 驱动或全局时间。用端点创建计数或测试驱动证明关闭 SD 时没有 SD 绑定，同时静态事件仍能收发。

### 4.2 SD 必测交错

以 [SD 协议一致性与发送测试](../../crates/protocol/src/sd/conformance_tests.rs)、[SD 驱动与套接字测试](../../crates/transport/src/internal_tests/discovery_driver_tests.rs)和[状态仿真](../../crates/protocol/tests/sd_stateful_simulation.rs)覆盖下表必测交错。每次注入后检查状态和外部动作，不能只比较最终稳态。

| 输入及顺序 | 必须观察到的结果 |
|---|---|
| 初始等待收到 Find，随后跨越重复阶段和半周期边界 | 核对静默、单播或组播、计时重置及零周期行为 |
| 同一 Session 序列先暂不可写，再失败，最后成功，重复提交成功通知 | 失败不消耗编号，成功只推进一次。分别覆盖单播、组播及 65535 回绕 |
| 对端 A 的已接纳回复失败，对端 B 可写 | B 继续发送。A 恢复后回复顺序正确，不能因队列压力漏答 |
| ACK 受阻，原注册退订或到期，同一线上标识重新订阅，再恢复写入 | 旧 ACK 不得确认新注册或发出旧初值。另测有效续订保留注册并使用当前端点 |
| 对端重启或安全关联失效，旧事件随后到达 | 旧路由、注册和待交付初值失效。必需关联恢复后再订阅 |
| 多条目数据报遇回复容量边界，随后恢复 | 校验整份准入、实际 ACK/NACK、Session/Reboot 和额度回收 |
| 静态目标被同身份动态订阅覆盖后退订 | 旧地址不恢复，无关静态订阅继续工作 |

每个变更集先运行 `sh scripts/test.sh --fast`，再运行受影响 crate 测试。首轮切换后至少覆盖协议、传输、Runtime、daemon 及以下独立对端场景。按 §1 设置 OpenSSL 环境。调试构建成功后再使用集成脚本。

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

单独构建并按本指南的模糊测试方法运行 `sd_stateful`，保留触发失败的最小输入。工作区测试不包含 `fuzz`。对已经迁移的入口搜索全部调用者，包含独立测试、模糊测试和示例。若迁移后某条命令选中零个测试，先修复入口再计入通过范围。

<a id="core-first-results"></a>
#### 首轮本机验证

在 macOS ARM64 上，与 `0a33f60` 对照的 36 条 SD 记录逐字节一致。§4.2 所列五个 crate 的 411 项测试和 10 个集成脚本全部通过。8 个模糊测试目标均能编译，`sd_stateful` 和 `runtime_stateful` 分别运行 25,000 和 12,000 次，未观察到崩溃。

执行 `cargo test --locked -p someipx-daemon --lib mixed_transport` 可运行[关联交错用例](../../crates/daemon/src/internal_tests/event_bridge_tests.rs)。另行验证时，代次 10 过滤 A、保留 B，代次 11 接管两项服务并退出后，代次 10 才刷新。两个关联均未恢复。SD 回复 TTL 为 0，代次 12 建立后重新订阅，回复 TTL 为 10。UDP 回环收到 32 字节，TCP 测试缓冲区写入 32 字节。测试通过 Writer 控制 TCP 任务顺序，未在物理链路上复现 TCP 重连。

三代连接交错运行 256 轮，交替改变两个旧任务刷新和退出的先后顺序，每轮结束时跟踪的任务数均归零。另一次测量中，保留一个长连接 Writer，同对端、同传输的其他任务依次注册并撤销 256 个不同的服务键。该 Writer 的 `superseded` 集合保留 256 个键，Writer 释放后集合随之释放。测量只统计注册表对象数量，未测 ECU 内存占用。

<a id="core-stage-checks"></a>
### 4.3 后续阶段的验收条件

阶段 3 先按 §1 完成快速检查，再从仓库根目录执行以下命令。保留阶段 2 的关联交错测试，为迁入协议内核的每项决策补充确定性测试。

```sh
cargo test --locked -p someipx-protocol -p someipx-runtime -p someipx-daemon
cargo build --workspace --all-targets --locked
python3 scripts/run-integration.py --parallel \
  tests/integration/service_tokens.py tests/integration/mixed_events.py \
  tests/integration/dynamic_field_capacity.py tests/integration/static_field_capacity.py
```

| 阶段 | 注入与观测 | 现有测试起点 |
|---|---|---|
| 3 | 协作提供者退出、并发抢占、最后退订与新订阅交错、旧 Setter 迟到。核对处理权、StopOffer、引用数、初值次数和失败保留旧值 | `service_tokens.py`、`mixed_events.py`、`dynamic_field_capacity.py`、`static_field_capacity.py` |
| 4 | 排列早到响应、写完成、超时、取消、撤权和重连。可通知的存活调用者最终只有一个结果，已提交结果不丢失，旧请求不重放。覆盖 FF、RR、E2E 和直连排空 | `application_races.py`、`direct_rr.py --bin-dir target/debug`、`lifecycle_closure.py`、`ipv6_secure_e2e_interop.py` |
| 5 | 两节点丢 ACK、重启、延迟旧通知，同时注入 TCP 短写和 TP 乱序。逐步对照独立判定，缩减后仍能复现同一失败。枚举小规模调用终止及跨分片关闭，说明模型边界和进展假设 | 两套有状态仿真、`runtime_stateful`、`sd_stateful`、`wire_tp` |
| 6 | 每类额度测所需值减一、相等、加一。注入预留后失败、切片滞留、扇出和退出。逐步核对存活计费等于实际使用，分片预留之和等于全局租借，排空后回到空闲值 | `runtime_payload_budget_tests`、`application_result_budget_tests`、`full_sessions.py`、`adversarial_flood.py` |
| 7 | 同线程、跨线程、同分片多域和跨分片多域下让队列饱和，同时断连、切换授权、读快照或退出工作线程。无遗留操作、描述符泄漏、死锁及跨域误撤销 | `multi_shard_tests`、`multi_domain_concurrency.py`、`domain_control.py` |
| 8 | 按同一配置验证独立对端、真实链路和目标 ECU，记录硬件、持续时间、错误及资源恢复。仿真中的安全关联状态不能覆盖真实握手验证 | [互操作](interop.md)、[TC8](tc8.md)、[性能与持续通信](performance.md) |

阶段 7 先后在同一节点、同一驱动下交替测 `ipc-reference`、`multi-domain-rr`、`multi-domain-events` 和大小消息混合负载。核实实际路径、错误数、P50/P99、吞吐、CPU、RSS、排队与定时延迟。按[性能指南 §5](performance.md)使用适用的配对阈值，其他场景列出原始差值及波动。出现回退先定位并修正，未经实测不宣称加速。

<a id="core-report"></a>
### 4.4 每轮交付与复核

跨模块收敛时按 §1 执行调试回归，最终提交或合入前在收敛代码上执行一次完整回归。中途失败只补跑失败项、受修改影响的检查和剩余步骤。SDK 依赖变化时同步检查离线包 crate 列表、锁文件、Rust/C/C++ 示例、导出及打包自测。目标板只运行交叉构建产物和测试脚本。

交付时在回复中列出以下信息，并同步中英文进度，避免另建跟踪文档。

1. 基准、候选提交或未提交差异范围，完成阶段、改变的所有者及移除的旧入口。
2. 从实际输入到状态提交的一条生产调用链和相应仿真入口，关键文件与符号，以及可重放的边界用例。
3. 实际命令、环境、执行用例数、结果、失败复现方法、未测范围及原因。注明哪些结论来自仿真、真实进程、实网或目标 ECU。
4. 与目标设计的偏差、资源和性能变化、尚存风险及下一步。存在双实现、无归属状态、漏答、重复完成、额度泄漏或未解释的回退时，保持相应阶段未完成。
