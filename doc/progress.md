# 实现进度与需求状态

[English](en/progress.md) | 简体中文

本文档统一记录 64 项产品需求的实现状态、已测范围与剩余工作。需求定义请参阅 [requirements.md](requirements.md)，系统架构设计请参阅 [design.md](design.md)，标准条款复核情况请参阅 [standards.md](standards.md)。

## 1. 现状摘要

目前已验证以守护进程集中路由为基础的通信主链路。

- 守护进程（`someipxd`）稳定运行并提供本地 IPC；
- Rust 与 C 应用可独立接入，完成服务发现（SOME/IP-SD）、事件订阅、方法调用（RR/FF）、Field 读写通知；
- 支持 UDP、TCP、透明 TP 分片重组以及 TLS/DTLS 安全通道；
- 已提供 `.sidl` 与 `profiles.toml` 代码生成器（`someipx-gen`），支持 Rust、C99 与零外部依赖 C++17 RAII（`--cpp-header`，兼容 `-std=c++17 -fno-exceptions -fno-rtti`）跨语言标准类型序列化；
- 已在本机回环与跨虚拟机环境完成回归、vSomeIP 3.8.0 双向互操作、TC8 §5.1.5 Server 及 §5.1.6 ETS 核心验证；另完成 Linux ARM64 与 x86_64 物理双机六小时双向混合通信、异常输入与重启恢复。

主 CI 与 macOS 回归已分开。[手动发布](validation/local.md#在-github-actions-发布-sdk)先交付 Linux x86-64 和 ARM64 包，macOS ARM64 包通过验证后补传到同一版本。

ETS 回绕与本机直连事件的[回归测试](validation/local.md)已同步初始 Offer 和首次通知的发送时机。

### 1.1 当前已知限制与未完成事项

**本机直连与守护进程重启。** 已在本机回归中完整验证方法与已订阅事件的对称直连路径查询（`method_path` / `event_path`）、在线授权、集中回退、控制连接断开撤销与重连重授、守护进程重启时多提供端并发抢占同一 Method 的独占仲裁与跨代延迟回复隔离、单提供端同时向本机直连/本机集中/远端 UDP 与 TCP 订阅者混合扇出（含 E2E `P04` 与 UDP SOME/IP-TP）及跨进程并发撤权，以及重启后 `Authorizer` / `authorize_direct` 权限收紧与双端不同顺序恢复（`tests/integration/lifecycle_closure.py`），并在 Linux x86_64 与 ARM64 完成[本机跨进程调用基线](validation/performance.md#1-本机跨进程调用基线)。目标车载 ECU 上的生命周期终验仍属第二阶段。

1. **跨平台部署**：目前主要在 macOS 与 Linux（x86_64/aarch64）完成验证；Windows 与 QNX 平台支持及真实嵌入式部署验收排期在第二阶段。
2. **标准数据类型与 E2E**：`someipx-gen` 的 Rust / C99 / C++17 RAII 编解码器已通过三语言有效与畸形字节流差分属性测试（`crates/codegen/tests/differential_fuzz.rs`）及 ASAN+UBSAN 守护进程跨语言互通（`examples/cpp_typed_codec_probe.cpp`）；独立 Python/OpenSSL 对端已完成 IPv6 `[::1]` TLS/DTLS + E2E（`P04`/`P04m`/`P07m`）双向方法与事件互通、非法证书拒收与篡改恢复（`tests/integration/ipv6_secure_e2e_interop.py`）；ETS 单播 Session ID 已在本机完成完整网络回绕，商用 CP/AP 对端与真实 ECU 验收尚未开展（PR-063、PR-064）。
3. **长期性能与实网压力测试**：Linux ARM64 本机直连 6 档与[跨机网络基线](validation/performance.md#2-跨机网络基线)均已满足当前 Q01 参考基线（本机小包 P50 为 78～87 µs、吞吐 11,000+ 次/秒，64 KiB 吞吐 4,600+ 次/秒，提供端常驻内存约 15～16 MiB），但尚未在目标 ECU 完成 Q01 终验。物理有线链路已完成六小时持续运行测试与 16 订阅端 64 KiB 事件分档测试（50 Hz 双向零丢包，ARM64 节点 100 Hz 发送零丢包、[100 Hz SDK 接收](validation/performance.md#arm64-100hz-reception)连续 10/10 轮 4800/4800 零丢包），大 UDP 突发在五元组预热与足够接收缓冲下双方向并发 4 / 16 / 32 均零丢包通过。8 小时以上稳定性测试及目标 ECU 的 Q01～Q03 指标仍待完成。

## 2. 状态定义

| 状态 | 含义 |
| --- | --- |
| **已实现** | 核心代码路径完整，关联的单元测试与本机集成场景均已通过 |
| **部分实现** | 已有部分场景可用，仍有功能、平台支持或目标环境验收待完成 |
| **未实现** | 尚未编写实现代码，或仅有接口类型定义 |

状态为“已实现”表示已通过当前测试套件覆盖的场景，不代表该需求在所有极端物理硬件环境下均已完成最终验收。

## 3. 需求状态总览

64 项需求中，已实现 56 项，部分实现 8 项，未实现 0 项。各项的已测范围和剩余工作见下表。

### 3.1 运行环境、接入与配置

| 需求 | 状态 | 现状与已测范围 | 还缺什么 |
| --- | --- | --- | --- |
| PR-001 二期目标平台支持 | 部分实现 | macOS 与 Linux 已有本机回归；Mac 交叉包已在 [Linux ARM64 与 x86_64 物理主机](validation/local.md#物理有线双机验证)之间双向通信，Windows GNU 已链接 C SDK 和程序，详见[交叉构建实测](validation/local.md#从-macos-检查跨目标交付包)；已完成 Android 平台层条件编译对齐（`SO_PEERCRED`、`/proc` 实例令牌、`SO_BINDTODEVICE`、`IP(V6)_MULTICAST_ALL`、`SO_PRIORITY`、`TCP_USER_TIMEOUT`、`AF_NETLINK` 及 `@abstract` `sd_notify`），待 Android 目标环境实机验收 | Windows 本地通信后端、QNX 厂商 SDP 构建、Android 目标环境实机验收，以及车载目标设备的网络上下线与资源测量 |
| PR-002 应用独立接入 | 已实现 | 多应用独立接入完成 RR/FF、Event 与 Field 通信已通过本机验证 | 复杂实网多拓扑测试 |
| PR-003 SDK 交付与使用资料 | 已实现 | Rust/C SDK、C99 与零依赖 C++17 RAII 头文件（`someipx.hpp`）、可重定位 CMake（`someipxConfig.cmake` / `someipxConfigVersion.cmake`，导出 `someipx::sdk_c` 与 `someipx::sdk_c_static`）与 `pkg-config`（`someipx.pc`）描述文件、示例与手册齐全；两种 Linux 交付包已在目标机运行，交付包内容、离线测试、解压目录内 CMake/`pkg-config` 编译链接验证与 C/C++ ASAN/UBSAN 验证通过，范围见[本机验证](validation/local.md#23-c-sdk-与发布交付包验证) | Windows 仍待目标机验证 |
| PR-004 独立配置组合 | 已实现 | 多文件合并无序一致；冲突配置明确拒绝并定位双方来源已测 | 更多端点失败组合 |
| PR-005 配置检查 | 已实现 | 分别校验提供与消费声明，支持事件组推导、SD 动态端点、保留 ID、业务套接字缓冲区、`tcp_keepalive`、`multicast_ttl`、`cyclic_offer_ms = 0`（强制 `ttl_seconds = 0xFFFFFF`）、域/服务/成员级 `tp_separation_time_us`（拒绝纯 TCP/TLS）及仅部署期允许的 `[runtime]` 资源上限校验 | 其余特殊参数边界组合 |
| PR-006 有效配置查询 | 已实现 | `someipxctl config check` 可离线查看合并后的端口、事件组、继承时序（含 `cyclic_offer_ms = 0`）、业务套接字缓冲区、`tcp_keepalive`、`multicast_ttl`、域/服务/成员级 `tp_separation_time_us`、`[runtime]` 配额与告警 | 更多默认与特殊值组合 |
| PR-007 运行中接入 | 已实现 | 运行期并发接入与配置冲突拒绝不影响已有应用通信已测 | 并发接入与端口预留失败交错 |
| PR-008 应用间协作 | 已实现 | 多应用协同提供同一服务，整体就绪（All-or-Nothing）与退出退化已测 | 实网多节点协同场景 |
| PR-009 服务操作所有权 | 已实现 | 提供、使用、订阅及注册归属明确；重复申请/释放与失败隔离已测 | 更多部分失败场景 |
| PR-010 Method 独占注册 | 已实现 | 守护进程在当前会话及跨重启重连时均强制校验 Method 独占处理权；`crates/daemon/src/internal_tests/lifecycle_closure_tests.rs` 与 `tests/integration/lifecycle_closure.py` 已验证守护进程被强制终止（`SIGKILL`）并重启后多提供端并发竞争同一 `(domain, service_id, instance_id, major, method_id)` 的唯一获胜仲裁、落败端确定性返回 `Conflict` / `Offline` 且不污染其余已注册能力、旧代令牌/直连授权失效及重启前延迟回复与新调用严格隔离 | 复杂实网多节点拓扑测试 |
| PR-011 应用退出、控制中断与本机直连 | 已实现 | 已验证授权直连、集中回退、控制断开撤销、独立单向发送、单提供端同时向本机 `socketpair` 直连订阅者、本机集中订阅者与远端 SOME/IP-SD 动态发现的 UDP/TCP 网络订阅者混合发布（覆盖 E2E `P04` 与多段 UDP SOME/IP-TP 精确一次投递）、跨进程并发 `unsubscribe` / `revoke_direct_grants` / 强制终止（`SIGKILL`）与守护进程重启恢复及退出后 `someipxctl status` 全部资源归零（`tests/integration/lifecycle_closure.py`）；Linux x86_64 与 ARM64 已完成本机直连与集中路径基准测量 | Windows/QNX 直连后端与目标 ECU 验收 |
| PR-012 启动与停止 | 已实现 | 已验证并发关闭、等待超时后继续通知线程退出、关闭排空串行回调、C/C++17 SDK 回调关闭与并发释放令牌防护、嵌入式 `DaemonBuilder`（含 `watchdog_interval` 与 `DaemonHandle::core_ready()`）与 `NOTIFY_SOCKET`（`sd_notify` `READY=1`/`STOPPING=1` 及与 `CoreHealth` 严格联动的 `WATCHDOG=1`，任务失败或 Reactor 活性超时立即停止喂狗）、守护进程重启收紧 `Authorizer`（含 `authorize_direct`、`Provide`、`RegisterMethod`）时的 SDK 失败关闭对账、提供端先恢复/消费端先恢复/双端并发恢复/仅守护进程重启（保留 Field 最新缓存值与 Getter/Setter/Notifier）、离线退出后全新进程接入及运行期配置冲突拒绝（`tests/integration/lifecycle_closure.py`） | 目标 ECU 部署生命周期验收 |

### 3.2 服务发现、事件与订阅

| 需求 | 状态 | 现状与已测范围 | 还缺什么 |
| --- | --- | --- | --- |
| PR-013 提供与撤销 | 已实现 | Offer/StopOffer、整体就绪触发及撤销提供时的状态隔离已通过本机与互操作测试 | 复杂配置与物理网络交错 |
| PR-014 查找与版本匹配 | 已实现 | 精确与通配查找、版本筛选、多主版本共存及容量满表替换策略已测 | 多域物理网络场景 |
| PR-015 有效期与可用状态 | 已实现 | 发现、续期、TTL 到期停用及状态通知顺序已通过受控时间与双机测试 | 更多 TTL 与重启交错组合 |
| PR-016 发现时序 | 已实现 | 初始等待、重复间隔、Main Phase 半周期单播/组播回复、`cyclic_offer_ms = 0` 静默主阶段（`PRS_SOMEIPSD_00421` / `00422` / `00356`，完成后零周期组播并单播响应 Find，拒绝有限 TTL）与非对称测试端口已测 | 其余随机时序与物理链路组合 |
| PR-018 对端重启与恢复 | 已实现 | 基于 Session/Reboot 识别重启、清理旧端点、停止主动 Find 与重建订阅已测 | 更多重启与在途调用交错 |
| PR-019 静态通信配置 | 已实现 | 静态 RR/FF/Field 及与动态 SD 关联切换已测 | 复杂组合与物理网络验证 |
| PR-020 事件与事件组 | 已实现 | 单/多事件组映射、17 组并发组播发送与退订重订已通过独立对端测试 | 多事件组混合传输场景 |
| PR-021 订阅状态 | 已实现 | ACK/NACK 校验、1024 逻辑对端上限保护、容量满拒绝与恢复重试已测（边界见[标准遵循](standards.md#已知偏差)） | 多组与安全连接并发场景 |
| PR-022 续订与重试 | 已实现 | 重试次数、缺 ACK 耗尽、迟到 ACK 恢复及混合传输连接等待已测 | 长期运行与物理链路异常组合 |
| PR-023 退订与共享订阅 | 已实现 | 共享订阅引用计数、最后使用者退出发 StopSubscribe 及重新订阅时的状态隔离已测 | 多组与安全连接同时退订交错 |
| PR-024 订阅传输与端点 | 已实现 | 源地址与备用订阅允许列表校验、固定组播例外、IPv4/IPv6 组播及链路本地地址已测 | 多组与资源压力场景 |
| PR-025 发布与分发 | 已实现 | 已测结果和业务队列满时的发布准入、服务重新提供时的事件隔离、连续发布的混合投递顺序、凭证绑定、协作未就绪保护、多目标发送公平性及越期取消 | 跨域混合并发压力 |
| PR-026 通知语义 | 已实现 | 来源与标识过滤、Notification Session 分配及部分 TP 发送计数已测 | 其余异常场景 |

### 3.3 方法调用

| 需求 | 状态 | 现状与已测范围 | 还缺什么 |
| --- | --- | --- | --- |
| PR-027 请求响应调用 | 已实现 | 本机与跨节点 RR 调用、乱序响应及延迟回复句柄已测。远端代理不再请求成功确认，已验证并发调用遇到乱序和重复响应后的结果归属及后续调用 | 其余错误场景 |
| PR-028 单向调用 | 已实现 | FF 无业务回复、本地队列拒绝及发送结果区分已测 | 网络发送故障注入 |
| PR-029 请求关联 | 已实现 | 可配置 Client ID 前缀、标识分配归还及提前/重用响应隔离已测 | 跨所有传输的长循环 |
| PR-030 超时与取消 | 已实现 | 已验证提前到期的请求可唤醒计时任务，覆盖取消、迟到响应、连接断开、出站 UDP 建连后与等待可写恢复后的超时零发包拦截（RR 与 FF 均不发包且不关闭共享连接）和 E2E 超时状态等待；异步调用者不再轮询时也能排空令牌上的回调 | 跨传输完整组合 |
| PR-031 方法错误 | 已实现 | Rust/C 显式区分 `Response` 与 `Error`、拦截内部码及处理者退出处理已测 | 其余标准错误码组合 |

### 3.4 Field

| 需求 | 状态 | 现状与已测范围 | 还缺什么 |
| --- | --- | --- | --- |
| PR-032 Field 能力组合 | 已实现 | Getter/Setter/Notifier 任意合法组合及保留标识拦截已测 | 全部网络组合枚举 |
| PR-033 Field 当前值 | 已实现 | 缓存读取、暂停后重新提供时保留值及注销释放已测 | 跨进程高并发竞态 |
| PR-034 Getter 与 Setter | 已实现 | Setter 串行交付、业务归一化及 Getter 回读已测 | 安全通道下的复杂组合 |
| PR-035 Field 初值 | 已实现 | 订阅生效后单播初值、静态/动态缓存满保护与恢复、不重放普通事件已测 | 异步写失败与安全压力交错 |
| PR-036 Field 更新与通知 | 已实现 | 实际值保存与广播、协作缺失暂停通知及恢复补发初值已测 | 全部传输组合 |

### 3.5 协议与传输

| 需求 | 状态 | 现状与已测范围 | 还缺什么 |
| --- | --- | --- | --- |
| PR-037 标准消息处理 | 已实现 | 标准报文头、长度、版本及错误组合单测与对端校验通过 | 其余消息组合 |
| PR-038 UDP 消息边界 | 已实现 | 单数据报多消息解析、1400 B 直接承载边界及异常消息隔离已测 | 其余异常与跨传输场景 |
| PR-039 TCP 通信 | 已实现 | 客户端连接复用、收到 StopOffer 后保持连接、TCP 字节流成帧与跨包解码及域级 `tcp_keepalive`（含 Linux ARM64 内核 `getsockopt(TCP_USER_TIMEOUT) == 5000` ms 回读与 `someipxd` 接收套接字 `ss -tio` 保活计时实测）已测 | 真实断链超时与其余异常同步场景 |
| PR-040 服务实例端点 | 已实现 | 跨服务与通知共享物理端点、多实例端口隔离及退出释放已测 | 真实多网卡与 VLAN |
| PR-041 IP 配置与通信 | 已实现 | IPv4/IPv6 单播与组播、域级 `multicast_ttl`（`IP_MULTICAST_TTL` / `IPV6_MULTICAST_HOPS`）、接口绑定与路由更新已通过本机及跨虚拟机验证；Linux 除 `lo` 外的域套接字与组播接收套接字按网卡绑定（`SO_BINDTODEVICE`，旧内核无权限时退回常规绑定）并禁用 `IP_MULTICAST_ALL` / `IPV6_MULTICAST_ALL`，已在 Linux ARM64（内核 6.18）与 Linux x86_64（内核 6.6）通过双命名空间 802.1Q VLAN 隔离实测（IPv4/IPv6 共享组播零串收，跨网卡单播不串到错误接口）；业务套接字缓冲区支持按域设置，已接入 UDP/DTLS 缓冲区回读、受限告警和 Linux 套接字丢包计数，见[本机验证](validation/local.md#业务套接字缓冲区) | 车载实机多物理网卡/VLAN 切换与二期平台；在其他目标平台验证显式缓冲区设置 |
| PR-042 网络上下线 | 已实现 | 路由事件监控、按域独立离线/恢复及接口下线通知已测 | 物理断链端到端实测 |
| PR-043 大消息传输 | 已实现 | 自动 SOME/IP-TP 分片与重组（覆盖 0 B 至数百 KiB 载荷）与域/服务/成员级 `tp_separation_time_us`（`member > service > domain`，共享端口/关联下慢速节流不阻塞 `0 µs` 全速报文）已测；本地接收与分流接收的出站 UDP 关联现已共用空闲小包直接发送与 Linux `sendmmsg` TP 批量发送（见[本机验证](validation/local.md#21-协议与核心运行时单元测试)和 [Linux ARM64 与 x86_64 物理节点实测](validation/performance.md#udp-send-mixed)）；物理双机六小时负载覆盖 64 KiB UDP TP。已在 Linux ARM64 虚拟机验证[已连接 UDP 的批量重组](validation/performance.md#tp-batch)。 | 高并发大包持续承载与目标 ECU 验收 |
| PR-044 分片重组 | 已实现 | 双向乱序、重复、缺片及多来源并行重组已测（有限乱序为已知偏离） | 安全、组播与压力组合测试 |
| PR-045 重组超时 | 已实现 | 域级可配置超时回收及交付阻塞期间继续回收已测；物理双机六小时负载覆盖缺片超时及同源恢复 | 二期目标平台 |
| PR-046 容量与资源 | 已实现 | 已验证多对端 TP 预分配、批量扩容、转乱序及超时回收时的容量计费。已验证载荷切片持有期间禁止复用、截断读取释放空间、满表对端隔离、部署期 `[runtime]` 配额与单会话防饿死隔离（`max_session_memory_bytes`、`max_session_pending_calls`，单会话触顶仅自身返回 `ResourceExhausted` 且释放/断开后精确归零，应用 `Attach` 提交 `[runtime]` 明确拒绝）、C SDK 按应用实例隔离 8 MiB 输入暂存上限及四目标回环交付 | 多对端混合负载对标 |
| PR-047 第一阶段字节流 | 已实现 | 字节流 IPC/API 及四类通信场景全部验证通过 | 更多传输组合覆盖 |
| PR-048 协议校验与互通 | 已实现 | 独立对端与离线测试覆盖 SD 选项边界、TP 重叠重组、嵌套载荷、位域和 12 种 E2E Profile 的确定性变异与恢复；`crates/runtime/tests/stateful_simulation.rs` 与 `crates/protocol/tests/sd_stateful_simulation.rs` 完成虚拟单调时钟下的多分片 `Runtime` 与 SOME/IP-SD 状态机不变量仿真；`fuzz/` 下全部 8 个 `cargo-fuzz` 目标（含新增有状态目标 `runtime_stateful` 与 `sd_stateful`）均已通过覆盖率引导 + LLVM ASAN 实跑零崩溃 | 持续多小时/CI 覆盖率语料探索 |

### 3.6 扩展、安全与诊断

| 需求 | 状态 | 现状与已测范围 | 还缺什么 |
| --- | --- | --- | --- |
| PR-049 外部 IAM 接入 | 已实现 | 不可伪造的操作上下文传递与策略扩展契约已通过替代组件验证 | 车端正式 IAM（不属一期范围） |
| PR-050 异常输入防护 | 已实现 | 固定种子变异、12 种 E2E Profile 变异测试、8 目标 `cargo-fuzz` + LLVM ASAN（含有状态 `runtime_stateful` 与 `sd_stateful` 零崩溃）、随机种子 `FastBuildHasher` 防碰撞、满表回收、300 秒非法 IPC 混合压力测试、7 个 C99/C++17 验证程序 ASAN+UBSAN 检查及 `tests/integration/adversarial_flood.py`（高密度乱序/重叠/超大偏移 UDP TP 分片洪泛、无 Cookie/伪造 Cookie DTLS 洪泛、慢速半开 TLS/DTLS 握手风暴及畸形 SD/SOME/IP 报文与正常 UDP/TCP/TLS/DTLS RR/FF/Event/Field 并发，重组内存与 RSS 有界且停机后 `someipxctl status` 资源归零）均已通过；[物理双机六小时异常并发](validation/performance.md#六小时物理双机实测)正常业务均正确，退出资源归零 | 持续多小时 `cargo-fuzz` 语料探索与目标 ECU 压力验收 |
| PR-051 TLS 与 DTLS | 已实现 | TLS/DTLS 证书与 mTLS 校验、RFC 6347 无状态 DTLS Cookie 交换（含伪造源地址洪泛单测）、慢握手取消、弱加密套件排除、在线证书更新，以及 Linux ARM64 上 SoftHSMv2 + OpenSSL 3.5 `pkcs11-provider` 实时 TLS/DTLS 双向握手与重载已通过；[物理双机](validation/local.md#物理有线双机验证)已完成双向通信及过期、非信任、名称不符证书拒收 | 物理硬件 HSM、二期目标平台与第三方加密互通 |
| PR-052 诊断数据保护 | 已实现 | 状态导出脱敏、内存事件记录器不保存载荷与密钥、日志不输出载荷/密钥及写入失败不影响主业务已测 | 真实文件系统满盘恢复复测 |
| PR-053 日志与问题定位 | 部分实现 | 已验证统一可插拔日志管线（默认 `stderr`、显式轮转文件、Rust/C 外部回调与阻塞/C 连接 `[sdk.logging]` 生效、双时间戳、十六进制协议 ID、可配置无锁令牌桶限流与运行期动态调级）、零磁盘 I/O 内存事件记录器（`someipxctl events`）、集中调用关联（含入站/出站 `peer`/`cli`/`ses` 与更新后的 `call_reason` 映射），以及安全重载脱敏分段报错、本机直连、入站连接上限、非 TP 字节预算、组播解码/任务故障、SD 坏 Option/重试耗尽、管理与观察者鉴权拒绝、SDK 后台断链及热路径限流 | 目标 ECU 实测与日志存储压力验收 |
| PR-054 状态与诊断 | 已实现 | `status`、`events` 与 `trace` 只读诊断在 128 满会话时仍可用，退出资源归零已测；`someipxctl trace ... --include-direct` 已验证 `AdminPolicy` 权限校验（满会话保留槽可用）、采样期临时撤销并暂停目标服务的方法直连以采集 `local` 分段统计，以及到期或诊断进程中途断开时的 RAII 自动恢复 `DirectOnline` 与 Flight Recorder 记录 | 目标平台并发验收 |
| PR-055 运行指标 | 已实现 | 调用结果、无法投递、恢复次数与分片错误按进程累计已测 | 目标负载容量与长时间运行开销 |
| PR-056 运行状态与就绪 | 已实现 | 已验证 UDP 接收注册失败、重试就绪及注册超时。集中控制连接状态（`control_state`）、对称的每方法与每已订阅事件数据路径状态查询（Rust `Application::method_path` / `Application::event_path`、C99 `sx_app_method_path` / `sx_app_event_path`、C++17 `ServiceToken::method_path` / `ServiceToken::event_path`，区分 `Centralized`、`DirectOnline` 与带 `UnavailableReason` 的 `Unavailable`）、局部降级、日志与回调阻塞隔离，以及单线程业务/订阅回调池满载阻塞期间物理/虚拟网卡反复上下线与域暂停/恢复交错（`crates/daemon/src/host_latency_test.rs`、`tests/integration/lifecycle_closure.py`）均已验证毫秒级状态通知且零死锁 | 目标 ECU 物理链路验收 |

### 3.7 质量目标与验收

| 需求 | 状态 | 现状与已测范围 | 还缺什么 |
| --- | --- | --- | --- |
| PR-057 性能测量与对标 | 部分实现 | [IPC 性能回退自动检测](validation/performance.md#ipc-regression)覆盖 PR 配对构建和 ARM64 本机 Q01 阈值。已完成 Linux x86_64 与 ARM64 的[本机跨进程基线](validation/performance.md#1-本机跨进程调用基线)、[跨机网络基线](validation/performance.md#2-跨机网络基线)及[按域分片多域并发实测](validation/performance.md#14-多网络域集中路径按域分片前后对照)（ARM64 本机直连 6 档领先 vSomeIP 3.8.0；4 域 8 客户端 `--workers 4` 在 x86_64 与 ARM64 单机及物理有线双机上均将运行时锁争用降至 0，x86_64 多域集中 RR 吞吐提升 36.9%～39.4%；64 KiB UDP 并发 4 / 16 / 32 与[物理有线大 UDP 分档](validation/performance.md#物理双机分档结果)零丢包通过） | 在目标车载 ECU 上验证最终性能指标（Q01～Q03） |
| PR-058 容量与资源测量 | 部分实现 | 分档测量应用、服务、在途调用与重组容量拒绝及释放恢复；[16 端点事件测量](validation/performance.md#物理双机分档结果)通过 50 Hz 基线与 200 Hz 恢复，ARM64 节点 100 Hz 发送 4800/4800，[100 Hz SDK 接收](validation/performance.md#arm64-100hz-reception)连续 10/10 轮 4800/4800 零丢包。已补测 100 Hz 事件与 [64 B RR 并发](validation/performance.md#udp-send-mixed)时的交付率和尾延迟。 | 目标环境组合负载与 Q02 数值 |
| PR-059 标准过载行为 | 已实现 | 容量内保留 SD 回复、成功才推进 Session/Reboot 及过载 `E_NOT_READY` 恢复已测 | 其余过载组合 |
| PR-060 混合负载测量 | 部分实现 | 完成 300 秒本机混合压力测试、8 路大 TP 与 4 目标事件并发；物理双机六小时双向小/大 UDP/TCP、FF、事件、Field 与异常输入并发通过 | 目标硬件部署验收 |
| PR-061 长期稳定性 | 部分实现 | 完成[物理双机六小时持续运行测试](validation/performance.md#六小时物理双机实测)，双向 78 轮应用恢复、正向 19 轮守护进程重启；常驻进程 RSS 后半程趋平，退出资源归零 | 8 小时以上及多日稳定性测试、单应用进程全程持续运行与目标 ECU 的 Q03 数值 |
| PR-062 网络不可用处理 | 已实现 | 受控注入与 Linux 虚拟接口下线均在毫秒级通知应用，不受订阅回调繁忙阻塞 | 真实物理网卡及 ECU 200 ms 验收；本轮为避免断网未执行物理断链 |
| PR-063 独立互操作与 TC8 | 部分实现 | vSomeIP 3.8.0（含两项修复补丁）双向业务与崩溃恢复通过；TC8 §5.1.5 Server（93 项）与 §5.1.6 ETS（含受保护回显和事件，结果见 [TC8 验证](validation/tc8.md)）已通过；`tests/integration/ipv6_secure_e2e_interop.py` 使用零 `someipx` 代码依赖的独立 Python + OpenSSL 对端在 IPv6 `[::1]` TLS 与 DTLS 上结合标准 E2E Profile `P04`（含 8 字节 SOME/IP 上半部报文头前缀保护）及方法专用 `P04m`/`P07m`，完成与 Rust 及 C99 应用的双向 RR/Event（含 IPv6 DTLS 多段 SOME/IP-TP）互通、非信任 CA/SAN 不符证书严格拒收及载荷/报文头篡改与序号跳变恢复验证 | 商用 AUTOSAR CP/AP 协议栈对端互通与真实车载 ECU 验收 |
| PR-064 标准类型序列化 | 部分实现 | `someipx-gen` 生成 Rust、C99 与零依赖 C++17 RAII（`--cpp-header`，兼容 `-std=c++17 -fno-exceptions -fno-rtti`）编解码器，已通过字节布局、C/C++ 内存泄漏计数、ETS 主要类型、`examples/cpp_typed_codec_probe.cpp` 在 ASAN+UBSAN 下的守护进程跨语言（Rust/C99/C++17）实时互通，以及 `crates/codegen/tests/differential_fuzz.rs` 的 `Rust == C99 == C++17` 有效与畸形字节流三方差分属性测试；12 种 E2E Profile 的标准测试向量、双守护进程保护通信、两个 E2E ETS 用例及 [Linux ARM64 与 x86_64 物理双机](validation/local.md#物理有线双机验证)双向保护通信、损坏检查与恢复均通过 | CP/AP 对端互通及真实车载 ECU 验收（覆盖范围见[标准遵循](standards.md#4-e2e-保护范围)） |
| PR-065 标准可追溯性 | 已实现 | 代码注释标注条款编号，`standards.md` 记录复核范围与已知偏差 | 随后续扩展同步扩大复核范围 |

测试方法与详细适用范围分别见[本机回归](validation/local.md)、[性能与容量](validation/performance.md)、[vSomeIP 双向互操作](validation/interop.md)及 [TC8 测试](validation/tc8.md)。

---

## 4. 剩余工作

### 4.1 第二阶段目标平台
1. **Windows**：本地 IPC（命名管道）、目的地址信息、DTLS 后端、daemon 端口与本地身份绑定及本机 Rust/C 应用验收。
2. **QNX（Tier 3）**：需用厂商 SDP 为对应系统版本构建，尚待目标机验证接口枚举、目的地址信息、UDP/TCP/组播、安全通信与退出清理。
3. **Android Automotive（`target_os = "android"`）**：已完成平台层条件编译对齐，待在配置 Android NDK 的环境与真实 Android Automotive 设备上完成交叉编译与实机验收。
4. **Linux/macOS 目标部署与 aarch64 受限环境**：安装部署、核心通信、资源占用及退出验收。

### 4.2 待扩大的验证范围
1. **物理双机链路扩展**：继续覆盖多拓扑与车载 ECU；Linux ARM64 与 x86_64 物理双机的基础通信、E2E 和安全通信结果见[双机验证](validation/local.md#物理有线双机验证)。
2. **多网卡/VLAN/IPv6 实网**：验证真实多网卡与 VLAN 环境下的组播隔离、IP 变更与反复上下线。
3. **高并发大 TP 与复杂竞态**：结合真实业务载荷评估同一来源多 Session 并行突发场景的处理需求，并在四核 Cortex-A72 已完成 10/10 轮 100 Hz × 16 × 64 KiB（每轮 3 秒）零丢包的基础上补充长时间持续近线速验证；扩展安全订阅、多组退订与 Field 初值交错测试。
4. **异常输入（Fuzz）**：`tests/integration/adversarial_flood.py` 已覆盖高密度 UDP TP 分片洪泛、TLS/DTLS 慢握手与伪造 Cookie 风暴及畸形 SD/SOME/IP 报文同正常四传输流量并发；`fuzz/` 下全部 8 个 `cargo-fuzz` 目标（含虚拟时钟有状态目标 `runtime_stateful` 与 `sd_stateful`）已完成覆盖率引导 + ASAN 搜索（零崩溃），后续可接入持续多小时语料积累与物理网卡多小时异常流量观察。
5. **E2E 与真实 ECU 验收**：在 CP/AP 对端核对保护范围和报文字节，在真实目标 ECU 与第三方对端上完成性能（Q01～Q03）与一致性终验。

### 4.3 待确认的外部条件
1. 目标硬件环境、网络拓扑与性能对标基准（用于最终确定 Q01～Q03 数值与 200 ms 断链测量起止点）。
2. 真实 ECU 对端的 E2E 配置、服务定义与互操作工具链版本。

<a id="core-migration"></a>
### 4.4 协议内核重构实施交接

**当前只实施阶段 3。** 阶段 0 至 2 已通过独立架构复审，连接代次替换和挂起写入问题已关闭。从包含本交接说明的仓库状态继续，修改前用 `git rev-parse HEAD` 记录起点，用 `git status --short` 检查工作区。`0a33f60` 仅用于对照迁移前的 SD 行为。

开始前阅读 [AGENTS.md](../AGENTS.md)、[产品边界](requirements.md#15-产品定位与职责边界)、[状态归属与执行边界](design.md#protocol-core)和[分阶段验证](validation/local.md#core-checks)。

#### 阶段 3 的实施范围与交付

1. 覆盖 PR-008 至 PR-012、PR-020 至 PR-026 和 PR-032 至 PR-036。沿 [registry](../crates/runtime/src/registry.rs) 和 [service_state](../crates/runtime/src/service_state.rs) 追踪提供者能力和代次变化，先提取服务可用性、Offer、StopOffer 与令牌失效的判定。
2. 沿 `subscription_intents`、`field_initial_values` 和[事件桥接](../crates/daemon/src/event_bridge.rs) 追踪共享事件组引用、初值交付和 Field 缓存提交。运行时与驱动继续负责 I/O 和资源管理。保留代次校验、挂起写入撤销及无关服务隔离。
3. 执行[阶段 3 验收与交付检查](validation/local.md#core-stage-checks)。同步中英文文档，说明状态归属变化、删除的入口、可重放用例和未测范围，然后停在阶段 3，交回独立复审。通过后再开始阶段 4。

#### 第一轮已完成范围

- 阶段 0 建立[可重复执行的 SD 行为对照](../scripts/verify-sd-baseline.py)，结果与验证范围见[首轮本机验证](validation/local.md#core-first-results)。
- 阶段 1 引入测试和模糊测试共用的[仿真基础](../crates/sim/src/lib.rs)以及[协议时间和身份类型](../crates/protocol/src/lib.rs)。[Runtime 仿真](../crates/runtime/tests/stateful_simulation.rs)与 [SD 仿真](../crates/protocol/tests/sd_stateful_simulation.rs)共用种子重放机制，各自保留独立断言。
- 阶段 2 将 SD 决策迁入 [SdMachine](../crates/protocol/src/sd/mod.rs)，由 [DiscoveryDriver](../crates/transport/src/discovery.rs) 负责套接字 I/O，守护进程同步快照并管理关联生命周期。仿真与 [SD 模糊测试](../fuzz/fuzz_targets/sd_stateful.rs)使用同一状态机。旧引擎、模拟后端及 wire 中重复的计时器已经删除。
- 迁移后的实现仍需在 Linux ARM64 与 x86_64 物理节点、嵌入式目标 ECU 上验证，并补充多小时持续运行测试。

#### 后续阶段

- **阶段 4，调用和直连。** 沿 [routing](../crates/runtime/src/routing.rs) 的 `remove_call`、[outbound](../crates/daemon/src/outbound.rs) 的 `response_mismatch`、[SDK 调用](../crates/sdk-rs/src/methods.rs)和[直连回复](../crates/sdk-rs/src/direct/calls.rs) 统一终止判定。再从[直连协调器](../crates/runtime/src/direct.rs) 分离端点操作。保留代理、IPC、SDK 各自的资源所有权。覆盖 PR-027 至 PR-031 和 PR-064。
- **阶段 5，整合仿真。** 接通多节点 SD、路由、订阅、Field、调用和实际 TP 重组。加入故障注入、最小失败序列和小规模并发模型。模型反例转为产品实现的回归用例。
- **阶段 6，资源。** 逐类跟踪分配、转移、释放和拒绝恢复，先贯通注册、调用和结果，再覆盖发布、Field、TP、SD 与直连。补齐 PR-046、PR-059 计费核对。对照[首轮测量](validation/local.md#core-first-results)，核算长连接 `Writer.superseded` 中不同服务键的数量、字节开销和退出回收。先用内部检查输出核算部署预算。新增公开 CLI、配置或预分配策略需单独定义需求与验收。
- **阶段 7，执行模型。** 先测量同线程执行、跨线程等待和定时延迟，再改 [shard](../crates/runtime/src/shard.rs)、[执行循环](../crates/daemon/src/execution.rs)、[IPC 分发](../crates/daemon/src/ipc_session.rs) 和[跨分片退出](../crates/runtime/src/lib.rs)。先验证关闭准入和清理确认，再切换全部写入口及快照读取，最后评估路由缓存。不可仅以删除锁或减少锁计数作为完成条件。
- **阶段 8，系统验证。** 按[本机验证](validation/local.md)、[互操作](validation/interop.md)、[TC8](validation/tc8.md) 和[性能验证](validation/performance.md) 复测交付包、外部对端与目标 ECU。缺失环境按 §4.1 至 §4.3 单列，不将架构迁移扩大为平台移植任务。

---

## 5. 已知限制

- Windows 后端尚未实现，QNX 仅完成部分 Unix 代码复用。
- 接口不可用通知耗时目前已在本机受控注入与 Linux 虚拟接口上验证，不含物理网卡断链及操作系统底层上报耗时，实车 200 ms 指标尚未在目标硬件验收。
- 本机日志保留份数受配置上限控制，超限会被覆盖；UDP 远程日志不保证送达。
- Linux `SO_PRIORITY` 与 `TCP_USER_TIMEOUT` 在非 Linux 主机（如 macOS）上显式配置时按契约返回 `Unsupported`；`SO_PRIORITY` 已在 Linux x86_64（内核 7.2）与 Linux ARM64（内核 6.18）实机验证通过，`TCP_USER_TIMEOUT` 内核回读与 `someipxd` 接收套接字保活计时已在 Linux ARM64（内核 6.18）验证通过。
- TLS/DTLS 双向认证（mTLS）、RFC 6347 无状态 DTLS Cookie 交换（`DTLSv1_listen`）、OpenSSL 3 `OSSL_STORE` 私钥 URI 加载以及证书/CRL 在线更新（`SIGHUP` 与 `someipxctl security reload`）均已实现，并在 Linux ARM64（OpenSSL 3.5 + `pkcs11-provider 1.0` + `SoftHSMv2 2.6.1`）完成实时 PKCS#11 双向 TLS/DTLS 握手与在线重载（`tests/integration/pkcs11_security.py --require-softhsm`）；物理硬件 HSM 仍待车载目标硬件验证。
- 系统不设置单条业务消息的统一硬上限，实际可发送规模受限于当前可用的共享字节额度。
- 当前代码生成器支持 `.sidl`、序列化 Profile 与可选例外覆盖，不支持直接导入 ARXML；不支持运行期配置动态更新与声明式独立进程 IAM 策略文件加载（当前提供进程内 `DaemonBuilder`、`Authorizer` 与 `authorize_direct` 接口）。

以下增强项不属于一期承诺，不计入上述完成率：运行期配置动态更新、逐字段来源解释器、声明式车端 IAM 策略表、每服务细粒度指标、自动重启故障任务、ARXML 导入。

---

## 6. 维护规则

- 实现进度只记录在本文件；需求定义只记录在 `requirements.md`；标准范围与偏差只记录在 `standards.md`；设计只记录在 `design.md`。
- 需求变化时同步修改 `requirements.md` 和本文件；实现或测试变化时只更新受影响的需求行与剩余工作，不在进度表里堆砌单次运行的机器细节或临时目录。
- 过时的文档直接删除或改写，不保留历史副本。
