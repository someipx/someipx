# someipx

[English](README.md) | 简体中文

someipx 是一套用 Rust 实现的高性能车载以太网 SOME/IP 通信协议栈与 SDK，由常驻的后台通信守护进程（`someipxd`，同时支持以 Rust 库形式嵌入上层进程）和易于集成的应用库（Rust SDK、C99 SDK 与零依赖 C++17 RAII 头文件封装）组成。

应用进程通过轻量级本地 IPC 接入守护进程，由守护进程统一管理本节点的网络套接字、服务发现（SOME/IP-SD）状态机、连接多路复用、TP 传输分片重组与 TLS/DTLS 安全通道。应用层无需关注底层 socket 操作与原始报文编解码，专注于应用功能本身的实现。

当前版本为 `v0.4.0`。本版本将协议核心状态机独立拆入 `someipx-protocol`，并将各网络域分片的读写归属固定到对应工作线程、补齐全链路资源配额边界。此前的 Linux 物理双机、vSomeIP 互操作及 TC8 Server 实测基于早期版本，尚未在当前版本重新执行；Windows 守护进程本地 IPC、QNX、硬件 HSM 与目标车规 ECU 验收未纳入本版范围。

---

## 快速导航

- **第一次体验通信？** 阅读 [快速开始指南](doc/user/quickstart.md)，在本地三步运行 daemon、消费者与提供者，观察异步发现与方法调用。
- **将 SDK 接入已有工程？** 查阅 [构建与安装](doc/user/README.md#构建与安装)。
- **编写应用代码？** 查阅 [应用 API 参考（Rust 与 C）](doc/user/api.md)，或[用同一份 `.sidl` 生成 Rust、C99 与 C++17 编解码器](doc/user/api.md#用同一份-sidl-定义生成-rustc99-与-c17-编解码器)。
- **配置网络域、端点与安全？** 查阅 [配置参考指南](doc/user/configuration.md)，部署前用 [`someipxctl config check`](doc/user/cli.md#部署前离线检查配置) 查看生效值。
- **了解本机方法和事件的 SDK 直连？** 参阅 [本机方法和事件直连](doc/user/runtime.md#本机方法和事件直连)。
- **排查通信故障或调用超时？** 查阅 [常见症状排查](doc/user/runtime.md#按症状排查) 与 [命令行诊断工具](doc/user/cli.md)。

---

## 核心特性

- **服务发现（SOME/IP-SD）**：严格遵循 AUTOSAR Foundation R24-11 SOME/IP-SD 规范，支持 Offer/Find/StopOffer、服务有效期（TTL）、版本匹配、对端重启自动恢复与半周期广播优化。
- **事件与发布订阅**：支持事件组（Eventgroup）映射、单播与组播订阅、ACK/NACK 握手确认、周期续订与自动重试。
- **丰富的通信模式**：
  - **方法调用（Method）**：支持请求-响应（Request-Response / RR）与单向调用（Fire-and-Forget / FF），具备超时控制、请求取消与迟到响应隔离。
  - **字段（Field）**：支持 Getter、Setter 与 Notifier 的自由组合，支持服务端当前值缓存及新订阅者初始值同步。
- **类型化序列化与代码生成**：提供 `someipx-gen` 代码生成工具（[代码生成器源码](crates/codegen/)），支持读取语言中立的 `.sidl` 数据定义与项目共享的 `profiles.toml` 序列化规则，分别为 Rust、C99 与零外部依赖 C++17 RAII 单头文件（`--cpp-header`，兼容 `-std=c++17 -fno-exceptions -fno-rtti`）生成独立的数据类型编解码代码，配合 `someipx` 完成端到端与跨语言数据收发。
- **端到端保护（E2E）**：可为方法、事件和 Field [配置保护](doc/user/configuration.md#给成员启用端到端保护)。Rust 与 C99 应用分别收到业务数据、单帧检查结果和可选的连续接收状态。
- **高性能传输栈**：
  - 支持 UDP、TCP、单播与组播，提供按域配置的 TCP Keepalive / Linux `TCP_USER_TIMEOUT` 死链检测、组播跳数限制（`multicast_ttl`）以及以太网 QoS（DSCP 与 Linux `SO_PRIORITY`）；
  - **透明 TP 分片（SOME/IP-TP）**：UDP 大数据自动分片传输、可选片间发送间隔节流（`tp_separation_time_us`，`PRS_SOMEIP_00731`）与乱序重组，应用始终提交与接收完整数据，无需关心网络 MTU。
- **汽车网络安全**：支持基于 TCP 的 TLS 与基于 UDP 的 DTLS 安全传输，强制证书、主体身份与[证书吊销列表](doc/user/configuration.md)校验，内置 RFC 6347 无状态 DTLS Cookie 交换（`DTLSv1_listen`）抵御源地址伪造洪泛，支持 OpenSSL 3 `OSSL_STORE` / PKCS#11 私钥 URI 加载与在线证书更新（`SIGHUP` / `someipxctl security reload`），握手失败即停止连接。
- **多应用协作服务**：多个本地独立进程可协同提供同一服务实例的不同方法与字段，对外统一呈现为单一服务提供者。
- **运行诊断与日志**：内置状态快照、零磁盘 I/O 内存协议事件回放（`someipxctl events`）、原生 `NOTIFY_SOCKET`（`sd_notify` `READY=1`/`STOPPING=1` 及与 `CoreHealth` 联动的 `WATCHDOG=1`）监管通知、自动轮转日志，以及基于 `someipxctl trace`（含按需授权的 `--include-direct`）的微秒级请求分段耗时采样。

---

## 使用 SDK 交付包

在 Linux x86-64、Linux ARM64 或 Apple 芯片 Mac 上，解压后进入包根目录，先检查随包配置，再按[快速开始](doc/user/quickstart.md)运行提供者和消费者。Windows GNU 包可用于编译和链接 SDK，其守护进程尚不支持本地通信。

```sh
bin/someipxctl config check examples/sdk-example.toml
(cd rust && cargo build --locked --offline -p someipx-sdk --example application_provider --example application_consumer)
```

守护进程、诊断工具和代码生成器已经位于 `bin/`，无需重新编译。Rust SDK 工作区位于 `rust/`；Cargo 命令应先进入该目录，以读取随包的离线依赖配置。C/C++ 头文件、库及可重定位的 CMake（`lib/cmake/someipx/someipxConfig.cmake`）与 `pkg-config`（`lib/pkgconfig/someipx.pc`）文件分别位于 `include/`、`lib/`。目录说明和接入步骤见[构建与安装](doc/user/README.md#构建与安装)。

---

<!-- repository-only:start -->
## 从源码构建与测试

完整源码构建需要 Rust 工具链、C 编译器、OpenSSL 3 开发库和 `pkg-config`。

```sh
# 编译守护进程 someipxd、诊断工具 someipxctl 及核心 SDK 库
cargo build --release --locked

# 编译内置示例
cargo build --locked -p someipx-sdk --examples
```

Linux 和 Windows 主 CI 与 macOS 回归独立运行。手动启动 [Release](.github/workflows/release.yml) 先发布两个 Linux SDK 包，macOS 包验证通过后自动添加到同一版本。操作步骤见[在 GitHub Actions 发布 SDK](doc/validation/local.md#在-github-actions-发布-sdk)。

本地打包时，在源码仓库根目录运行 `sh scripts/package.sh`。脚本完成解压自测后会打印 `target/package/` 下的输出位置；仅修改文档或打包清单时，可用 `sh scripts/package.sh --fast` 复用已有 Release 产物快速校验目录结构、文档剥离与归档链接。为另一台设备生成交付包，见[从源码为另一台设备打包](doc/user/README.md#从源码为另一台设备打包)。

- **开发迭代与回归**：日常改动先运行 `sh scripts/test.sh --fast`（格式、接口/词表、Clippy 与文档检查）和受影响的单测或集成脚本；需要跳过 Release 构建跑完整调试回归时使用 `sh scripts/test.sh --no-release`；提交前或 CI 在根目录运行 `sh scripts/test.sh` 执行含 Release 构建的完整本机回归套件（集成脚本默认并行执行，可通过 `SOMEIPX_TEST_JOBS=1` 切回串行排查）。Linux 的 IPv6 组播测试需要 `ip`、`unshare` 和可用的非特权用户命名空间；测试会创建独立的虚拟网卡，不修改宿主机网络。
- **文档基础校验**：运行 `python3 scripts/check-docs.py` 验证文档链接与需求引用完整性。

---

<!-- repository-only:end -->

## 架构与规范参考

以下资料说明系统架构与协议遵循情况；SDK 包的接入和运行方法以[用户手册](doc/user/README.md)为准。

- [系统设计](doc/design.md)：系统架构分层、状态机模型、多应用协作机制与设计取舍。
- [标准遵循](doc/standards.md)：AUTOSAR 协议基线、已复核条款与已知偏差。

<!-- repository-only:start -->
## 开发与验证资料

以下资料面向源码仓库的维护者与测试人员，不包含在对外交付的 SDK 包中：

- [产品需求](doc/requirements.md)：64 项产品需求的具体验收条件与行为定义。
- [实现进度](doc/progress.md)：逐条需求的状态跟踪、已知限制与剩余工作。
- **测试与验证报告**：
  - [本机回归与 SDK 接口验证](doc/validation/local.md)
  - [性能、容量与持续通信验证](doc/validation/performance.md)
  - [vSomeIP 双向互操作验证](doc/validation/interop.md)
  - [TC8 §5.1.5 Server 测试](doc/validation/tc8.md)和[§5.1.6 ETS 逐项测试](doc/validation/tc8.md#在本机运行-516-ets)
<!-- repository-only:end -->

---

<!-- repository-only:start -->
## 仓库结构

```
crates/
  wire/           SOME/IP 协议与 SD 报文编解码、基础类型编解码与 TP 分片重组（不依赖操作系统）
  protocol/       不依赖操作系统的协议核心状态机（单调时间、身份标识、SD、服务与令牌、订阅、Field、方法调用与直连协调）
  sim/            仅供测试与模糊测试使用的确定性仿真框架（虚拟时钟、多节点仿真与有界并发模型）
  codegen/        `.sidl` 数据定义与 `profiles.toml` 规则解析、Rust/C99/C++17 序列化代码生成器（someipx-gen）
  ipc/            daemon 与本地应用之间的高性能二进制 IPC
  config/         TOML 配置文件解析、合并与完整性校验
  platform/       操作系统抽象层、网络套接字与 TLS/DTLS 安全后端
  transport/      真实套接字 SOME/IP-SD 驱动（DiscoveryDriver）、带目的地址元信息的 UDP 套接字与批量 UDP 收发辅助
  runtime/        按网络域分片的运行时核心（会话、分片线程调度、路由、配额与诊断）
  daemon/         守护进程、按域绑定的工作线程与网络/IPC I/O 层（生成 someipxd 与 someipxctl）
  sdk-rs/         面向 Rust 开发者的 SDK crate
  sdk-c/          面向 C/C++ 开发者的 C99 头文件、零依赖 C++17 RAII 头文件（someipx.hpp）与库
  observability/  高性能轮转日志与运行时指标采集
examples/         C/C++ 语言验证示例与参考 TOML 配置文件
fuzz/             面向 wire、SD、TP、E2E、IPC、配置解析及有状态协议/运行时仿真的覆盖率引导模糊测试目标
tests/            端到端集成测试、互操作测试与 TC8 一致性测试
scripts/          构建、打包、代码检查与测试脚本
doc/              双语用户手册、系统设计、规范遵循与验证文档
```

---

## 参与开发

在修改代码或提交补丁前，请先阅读 [AGENTS.md](AGENTS.md)。其中关于不保留历史兼容包袱、统一文档归属和代码可读性的约定适用于所有贡献者。
<!-- repository-only:end -->

---

## 许可证

本项目基于 `MIT OR Apache-2.0` 双许可证开源，开发者和使用者可任选其一遵循，详见 [LICENSE-MIT](LICENSE-MIT) 与 [LICENSE-APACHE](LICENSE-APACHE)。
