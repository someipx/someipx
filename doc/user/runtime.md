# 运行与故障排查

[English](../en/user/runtime.md) | 简体中文

[返回用户手册](README.md) · [命令行工具](cli.md) · [配置参考](configuration.md) · [应用 API](api.md)

本文档面向系统集成与测试工程师，说明通信守护进程（`someipxd`）的启动参数、运行机制、日志查看方法以及常见通信故障的排查步骤。

以下命令从 SDK 包根目录执行；工具位于 `bin/`，不要求预先加入 `PATH`。

---

## 启动与管理通信守护进程（daemon）

`someipxd` 是负责本节点网络收发与协议状态管理的常驻进程。默认将结构化日志输出到 `stderr`（便于系统日志采集或前台调试），需要调整级别、限流或开启本地轮转文件时，直接在统一的部署配置文件的 `[logging]` 节中声明即可（详见[日志配置](configuration.md#节点日志配置)）。

```sh
# 基础启动命令
bin/someipxd --socket /tmp/someipxd.sock --workers 4 \
  --config examples/sdk-example.toml
```

Linux 上应先把示例配置的接口 `lo0` 改为 `lo`，也可使用[快速开始](quickstart.md)生成的临时配置。目标 ECU 部署时，把 `--config` 换成实际配置文件的绝对路径。

### 启动命令行参数

| 参数 | 说明 | 默认值 / 限制 |
| --- | --- | --- |
| `--socket PATH` | SDK 和诊断工具连接守护进程的 Unix 套接字（建议置于受控权限目录，如 `0750`/`0700`） | 默认 `/tmp/someipxd.sock`，权限为 0600 |
| `--socket-mode MODE` | Unix 套接字八进制权限位（须保留属主读写，范围 `0600..0777`） | 默认 `0600` |
| `--socket-group GROUP` | Unix 套接字属组（数字 GID 或系统组名），用于异 UID 进程接入 | 默认不修改 |
| `--admin-socket PATH` | 可选专用控制 Unix 套接字（固定 `0600`，供 `root` 或同 UID 的系统管理进程使用）；指定后拒绝在主套接字执行写控制命令；需要放行非 root 异 UID 进程时请复用主 `--socket` 与 `--admin-uid` | 默认不启用；须与 `--socket` 不同 |
| `--admin-uid UID` | 允许执行 `security reload`、`domain pause/resume` 与 `log level/reset` 的内核 UID（可重复） | 默认仅允许守护进程自身有效 UID |
| `--lock-platform-config` | 锁定平台级配置：`domains` 与 `security_profiles` 仅允许由启动 `--config` 加载，应用仍可独立提交 `services`/`remote_services` 引用预加载名称 | 默认关闭 |
| `--config FILE` | 加载的 TOML 配置文件路径（可重复传入多个文件整体合并） | 可重复；任一配置校验失败则全部不生效 |
| `--workers N` | 网络收发与协议处理工作线程数 | 默认 `min(可用CPU核心数, 4)`，范围 1～16 |
| `--allow-unconfigured` | 允许应用在未配置声明的情况下接入（仅供本地开发调试使用） | 默认关闭；未配置的应用默认仅允许状态诊断 |

### 本机方法和事件直连

macOS 和 Linux 自动启用本机直连，无需额外配置或启动参数。单一提供者的普通请求响应（RR）、单向方法（FF）和已订阅事件（含启用端到端保护的成员）由本机 SDK 通过守护进程创建并下发的共享 Unix 套接字直接传送。字段、协作提供的服务和远端通信仍由守护进程处理。Windows、QNX 当前不支持这条直连路径，会自动走守护进程集中转发。

直连的单向发送和事件发布成功表示 SDK 已接收发送任务，不保证对端已经执行回调。当某个本机直连订阅者的发送队列或字节上限耗尽时，发布端会收到资源不足错误（`ResourceExhausted`），**SDK 不会改走守护进程向该直连订阅者补发同一条事件**（其他本机直连订阅者及非直连或远端订阅者仍按原路径正常投递）。因此一次发布可能已有部分订阅者收到通知，应用应避免盲目重发。

用 `someipxctl --socket /tmp/someipxd.sock status` 查看 `direct.active_grants`（守护进程已签发且尚未撤销的直连授权数）和 `direct.centralized_calls_forwarded`（经守护进程集中转发的调用计数）。应用侧可通过对称的路由状态接口查看具体方法或已订阅事件当前生效的数据路径：
- **Rust**：`Application::method_path(&token, method)` 与 `Application::event_path(&token, event)`（返回 `Centralized`、`DirectOnline` 或附带 `UnavailableReason` 的 `Unavailable`）；
- **C99**：`sx_app_method_path`（`sx_method_path_status`）与 `sx_app_event_path`（`sx_event_path_status`、`sx_event_route`）；
- **C++17（`include/someipx.hpp`）**：`ServiceToken::method_path(method)` 与 `ServiceToken::event_path(event)`。

未订阅或退订后的普通事件会立即卸下本地直连授权并返回 `Unavailable`（原因 `NotSubscribed`），尚未激活时返回 `SubscriptionInactive`；Field Notifier、协作服务与远端订阅保持返回 `Centralized`。

控制连接断开时，SDK 关闭直连并结束未完成的调用。恢复连接后，请重新发现服务并取得新令牌。对可能已执行的请求，应先核实业务结果再决定是否重试。

### 进程停止与退出机制
- **就绪与活性喂狗通知（`NOTIFY_SOCKET` / `WATCHDOG_USEC`）**：在 Unix 平台上，当环境变量 `NOTIFY_SOCKET` 指向有效的本地数据报套接字（支持文件系统路径及 Linux/Android 抽象命名空间 `@name`）时，`someipxd` 会在配置加载、端口绑定与 IPC 监听就绪后自动发送 `READY=1`，并在进入优雅退出前发送 `STOPPING=1`，无需链接外部 `libsystemd`，可直接配合 `systemd` `Type=notify` 或上层执行管理器使用。当同时配置了 `WATCHDOG_USEC > 0`（且未设置 `WATCHDOG_PID` 或与当前进程 PID 一致）或嵌入式宿主通过 `DaemonBuilder::watchdog_interval` 指定周期时，守护进程按 `max(WATCHDOG_USEC / 2, 10 ms)` 周期检查 `!stopping && CoreHealth::ready()`，仅在所有关键组件处于 `Running` 且所有 Reactor 线程未超期（`HEALTH_STALE_AFTER`）时发送 `WATCHDOG=1`；一旦任一关键任务变为 `Failed` 或 Reactor 超期，立即停止喂狗。嵌入式 Rust 宿主也可直接轮询 `DaemonHandle::core_ready()`。
- **正常停止**：在前台运行时按 `Ctrl-C`，或向进程发送 `SIGINT` / `SIGTERM` 信号。守护进程会依序完成以下收尾动作：
  1. 停止接受新的网络与 IPC 连接；
  2. 向外部网络广播服务的 StopOffer 通告；
  3. 回收网络套接字与线程池；
  4. 刷新并同步日志写入缓冲区；
  5. 清理本地 UNIX Socket 文件并正常退出（退出码 0）。
- **异常恢复**：如果系统断电或进程被强制终止（`SIGKILL`）导致遗留了旧的 socket 文件，在重新启动前，请先使用 `ps aux | grep someipxd` 确认旧实例确实已退出，然后清理残留的 socket 文件再行启动。
- **在线证书/CRL 更新**：替换证书或吊销列表文件后，向 `someipxd` 发送 `SIGHUP` 或执行 `someipxctl --socket <控制或主套接字路径> security reload`。重载成功会递增上下文代次，现有安全连接会重置并按新上下文重建；仅在任一文件校验失败回滚时，保持旧上下文与在途连接不受影响。
- **域级通信启停**：通过 `someipxctl --socket <控制或主套接字路径> domain pause <DOMAIN>` / `domain resume <DOMAIN>` 按域暂停与恢复 SD 及业务流量，供上层状态管理调用。暂停操作等待该域发出 `StopOffer` 与 `StopSubscribe` 后返回，不影响其他网络域；若设置了 `--admin-socket`，此类控制命令仅能在 `--admin-socket` 上执行，且须满足 `--admin-uid` 校验。部署时建议将 `--socket` 与 `--admin-socket` 置于受控权限目录（如 `0750` 或 `0700`），避免 bind 到权限调整之间暴露给非授权本地用户。

---

## 常见通信症状排查指南
<a id="按症状排查"></a>

当系统出现调用超时、收不到事件或服务无法发现时，可按照以下诊断路径排查：

### 1. 应用无法连接守护进程（Connection Refused / Not Found）
- **步骤 1**：检查守护进程是否正在运行：`pgrep -l someipxd`。
- **步骤 2**：检查双方使用的 Socket 路径是否严格一致：默认使用 `/tmp/someipxd.sock`。
- **步骤 3**：检查 Socket 文件的读写权限（默认仅限启动 daemon 的同一用户或 root 访问）。
- **步骤 4**：确认 Socket 路径所在的目录真实存在且有可写权限。

### 2. 服务注册成功，但外部客户端“不可见”或无法调用
- **检查能力齐备性**：someipx 遵循“整体就绪（All-or-Nothing）”原则。请确认：
  - 该服务声明的所有 Method 是否均已注册了业务处理函数？
  - 该服务声明的所有 Field 是否均已注册了 Getter/Setter/Notifier，且已提供有效初始值？
  - 如果一个方法尚未注册，守护进程不会对外广播 Offer。
- **检查网络端点与网卡状态**：使用 `someipxctl status` 查看 `diagnostics.domains`，确认网卡（如 `eth0`）是否处于在线状态，IP 地址与端口是否正确绑定。
- **检查版本契约**：检查消费端要求的 `major` 与最低兼容 `minor` 是否与提供端匹配。

### 3. 订阅了事件但始终收不到数据
- **检查事件映射**：在配置文件中，该 Event ID 是否已归入某个 Eventgroup（事件组）？
- **检查订阅状态**：通过消费者 SDK 订阅回调中的 `SubscriptionStatus` 观察：
  - 若为 `PendingAck`：说明订阅报文已发出，正在等待对端响应。检查本机包过滤规则（如 `iptables`/`nftables`）、VLAN 配置或以太网交换机 ACL 是否拦截了 UDP/TCP 单播端口；
  - 若为 `Active`：说明对端已确认。此时应转向检查提供端是否有调用 `publish_event` 产生新数据。
- **检查组播支持**：如果配置了组播事件分发，确认网卡是否启用了 MULTICAST 标志，交换机是否开启了 IGMP Snooping。

### 4. 收到数据丢失告警（Data Loss / Gap）
- **现象**：应用注册的数据丢失告警处理函数被触发。
- **根因分析**：通常是因为消费端业务处理过慢，导致 SDK 内部的回调队列积压达到上限，新到达的数据包被保护性丢弃。
- **解决对策**：检查消费端的回调函数是否存在耗时操作（如同步文件 I/O、繁重计算）；将复杂计算移至后台线程池异步处理，保持 SDK 回调轻量快速。

### 5. TLS / DTLS 安全握手失败
- **检查证书有效性**：使用 `openssl x509 -in cert.pem -text -noout` 检查证书有效期及主题名。
- **检查 Server Name**：配置中的 `server_name` 必须与对端证书中的 CN（Common Name）或 SAN（Subject Alternative Name）精确匹配。
- **检查文件权限**：确保证书和私钥文件对 daemon 运行账号可读。注意：**安全握手失败时系统会直接阻断通信，不会静默回退到明文**。

<a id="udp-socket-diagnostics"></a>
### 6. 小 UDP 正常，但大包或并发调用超时

64 KiB 业务数据需要约 48 个 TP 分片；任一分片丢失都会使整条消息无法交付。排查时先查看守护进程的 TP 重组统计和接收机的内核 UDP 丢包计数，而不是只延长调用超时：

```sh
# 1. 查看守护进程累计 TP 重组失败计数与最近失败明细
bin/someipxctl status | jq '.Ok.Snapshot.value.connections.active[] | select(has("udp_buffers")) | {id, domain, role, local, peer, state, error_kind, datagram_retained_bytes, udp_buffers, udp_socket_drops}'
bin/someipxctl status | jq '.Ok.Snapshot.value.connections | {tp: {tp_timeouts: .metrics.tp_timeouts, tp_session_superseded: .metrics.tp_session_superseded, tp_resource_rejections: .metrics.tp_resource_rejections, tp_invalid_segments: .metrics.tp_invalid_segments}, recent_tp_failures}'

# 2. 在 Linux 上查看内核 UDP 接收/发送缓冲丢包与各套接字的实际队列容量
nstat -az UdpRcvbufErrors UdpSndbufErrors
ss -u -a -m -p
```

出站 UDP 关联的 `ready` 表示本节点已完成接收套接字注册，对端是否可用还需单独确认。注册失败或超时时，查看 `error_kind` 和 `connections.health.affected`。同一关联重试成功后，对应故障会清除。

查看业务 UDP/DTLS 连接的 `udp_buffers`。每个方向的 `receive_requested_bytes`、`send_requested_bytes` 是请求值，`receive_actual_bytes`、`send_actual_bytes` 是内核原始回读值。Linux 将内核接受的请求值加倍后返回，判断是否受限时先将回读值除以 2。例如申请 1 MiB、回读 2 MiB 表示满足请求。若 `receive_limited` 或 `send_limited` 为真，守护进程会限频记录 `network.udp` 的 `event=buffer_limited`，请分别检查 `net.core.rmem_max` 或 `net.core.wmem_max`。回读失败时 `udp_buffers` 为 `null`，通信仍可继续。

Linux 的 `udp_socket_drops` 是该套接字自创建以来的内核累计接收丢包数（32 位，可能回绕）。比较同一套接字的两次读数。新建套接字会重新计数，多个连接共享同一套接字时不要相加。平台不支持或读取失败时为 `null`。计数增长不能单独证明缓冲区不足，也不等于丢失的完整 TP 消息数。

结合 `someipxd.log` 中的 `network.tp` 告警日志，可按下面四类原因分别定位：

1. **内核接收缓冲丢包**：`UdpRcvbufErrors` 增长时，结合对应套接字丢包增量检查接收队列容量。守护进程默认分别为 UDP 域端点和可复用接收端点申请 1 MiB 发送、接收缓冲，实际大小仍受操作系统限制；在 Linux 上可检查内核上限 `net.core.rmem_max`，并在配置 `[domains.socket_buffers]` 中提高 `udp_receive_bytes`（例如大包并发突发场景可设为 `4194304` 即 4 MiB，见[配置参考](configuration.md)）。
2. **跨会话分片交错覆盖（`tp_session_superseded`）**：内核没有丢包，但 `network.tp` 记录同一对端与方法上相邻 `session_id` 交替覆盖。按协议条款 `PRS_SOMEIP_00742` 与 `PRS_SOMEIP_00750`，同一来源、客户端与方法在同一时刻只保留最新激活的重组会话；该现象通常由同一客户端向同一方法连续并发发送大包、或高频大事件经过会动态切换转发路径的交换机/路由器产生乱序引起，可排查中间网络设备、降低同方法大包并发度或改用 TCP。
3. **重组超时（`tp_timeouts`）**：收到部分分片后在超时期限内未收齐其余片段，多见于对端中途停止发送或中间链路静默丢片；可排查网络丢包并在 `[domains]` 中检查 `tp_reassembly_timeout_ms`。
4. **重组容量拒绝（`tp_resource_rejections`）**：在途大消息数或保留字节数达到重组上限。对于提供 `datagram_retained_bytes` 的套接字，该值包含 TP 缓冲区预留容量、管理开销和仍被引用的载荷。

如果同一 SDK 会话的多个订阅同时停止接收，检查故障前后 `metrics.session_queue_failure` 的增量，按会话关联 `daemon.session_queue` 与 `runtime.delivery` 日志。断开原因为 `queue_bytes_exhausted` 时，守护进程已无法向该会话继续投递。请检查 IPC 写入与应用消费速度。计数表示入队失败次数，不能直接换算成缺失通知条数。

缓冲只能吸收短时突发；如果持续负载超过物理链路或处理能力，应降低发布速率、并发量或订阅端点数；要求大载荷完整可靠交付时，也可选择 TCP。

---

## 容量与资源上限
<a id="容量和资源上限"></a>

为了保证内存可控，someipx 内部的所有缓冲区与队列均设有固定容量上限，防止内存无限制增长：

| 资源类别 | 默认容量 / 上限 | 说明与调优建议 |
| --- | --- | --- |
| 本地应用会话 | 最大 128 个 | 单台机器上允许同时接入守护进程的独立进程及内部远端代理会话总数 |
| 入站网络会话 | 最大 512 个 | 远端 TCP/TLS/DTLS 连接与 UDP 端点使用的独立会话上限，不占用本地应用名额，可通过 `someipxctl status` 的 `network_sessions` 字段查看 |
| 发现服务实例总数 | 最大 4096 个 | 全局发现表中缓存的服务实例上限 |
| SDK 回调队列 | 收到的业务回调、服务发现回调和订阅状态回调各有 128 项上限 | 正在执行和排队的任务都占名额。某类回调积压时，优先检查对应处理函数是否阻塞 |
| 单个应用 Field 缓存 | 累计 8 MiB | 缓存所有 Field 当前值的内存上限 |
| C SDK 输入暂存区 | 每个应用实例 8 MiB | 按 `sx_app` 实例独立计数，同一进程内多个应用互不挤占；超限时返回 `SX_RESOURCE_EXHAUSTED` |
| UDP TP 分片重组 | 单播 4 MiB / 128 个，组播 2 MiB / 32 个 | 正在等待拼接的在途大消息重组上限 |
| 报文分段超时 | 默认 1000 毫秒（可配） | 在 `[domains]` 中通过 `tp_reassembly_timeout_ms` 调节 |

当某个资源池达到上限时，SDK 会立即向调用方返回 `ResourceExhausted`（C 为 `SX_RESOURCE_EXHAUSTED` / -14）。排查时可通过 `someipxctl status` 查看各资源池的当前占用。

---

## 日志与故障定位分析
<a id="日志与故障信息"></a>

### 日志输出目标与动态调级
- **默认输出到 `stderr`**：`someipxd` 与 Rust/C 应用默认直接输出结构化单行日志到 `stderr`，不隐式创建本地日志文件；应用侧无需任何额外后台日志线程，也支持通过环境变量 `SOMEIPX_LOG`（如 `SOMEIPX_LOG=warn,sdk.call=debug`）控制级别。
- **显式本地轮转文件**：守护进程在统一配置文件 `[logging]` 中设置 `file`（可选 `max_bytes`、`keep_files`）落盘，应用侧通过 `[sdk.logging]` 或 `set_log_file` / `sx_set_log_file` 显式开启有界轮转文件。
- **接入外部日志框架**：应用侧通过 `set_log_handler` / `use_rust_log_facade` / `sx_set_log_handler` 将脱敏日志直接送入 `ara::log`、DLT、QNX `slog2`、上位机界面或第三方日志库。
- **运行期免重启调级**：守护进程支持通过 `someipxctl log level <SPEC> [--duration SECONDS]` 临时或持久调整级别与模块过滤，并通过 `someipxctl log reset` 恢复启动配置（详见[命令行工具](cli.md)）。
- **内存协议事件回放（零磁盘 I/O）**：即使未开启磁盘日志文件，守护进程仍持续在 1024 条固定容量的内存环形缓冲区中记录关键协议事件（域启停、SD 重启、订阅状态、直连授权/撤销、TP 失败及 TLS/DTLS 证书重载与握手异常，不保存业务载荷与密钥），随时可通过 `someipxctl events [--domain D] [--category C] [--limit N]` 导出排查。

### 一行日志怎么看？

daemon 与 Rust/C 应用均输出单行文本日志，例如：

```text
2026-11-15 16:19:50.240+08:00 WARN pid=20892 tid=12332606 sdk.c mono_ms=1849201 - operation=sx_app_connect status=-5
```

- **双时间戳**：行首为带时区的系统壁钟时间（精确到毫秒，便于追溯多日历史记录）；`mono_ms` 为全节点共享的单调毫秒计时（Linux 为 `CLOCK_BOOTTIME`，macOS 与 QNX 为 `CLOCK_MONOTONIC`），即使冷启动对时跳变也可精确对齐同一节点上 daemon 与各应用的事件间隔。
- **产生位置**：`pid` 与 `tid` 分别为进程号和产生事件的操作系统线程号（若当前平台无法获取线程号，则显示 `tid=-`；有线程名时另附 `thread=名称`）。
- **事件内容**：关注日志级别、模块名和 ` - ` 之后的统一 `key=value` 正文（上例表示 C SDK 连接调用返回配置错误）。所有 SOME/IP 协议标识统一以十六进制输出（如 `svc=0x1234`、`inst=0x0001`、`method=0x0001`、`event=0x8001`、`eg=0x0001`、`cli=0x0101`、`ses=0x0001`、`rc=0x55`）。高频网络/协议异常路径内置两档可配置无锁令牌桶限流：控制/协议档（`network.sd`、`network.connection`、`network.tp`、`network.listener`、`sdk.e2e`）默认 `20/500ms`（20 条突发全量放行、稳态 2 条/秒），数据面热路径档（`network.ingress`、`network.egress`、`network.response`、`network.event`、`runtime.delivery`、`runtime.event`）默认 `10/1000ms`（10 条突发、稳态 1 条/秒），风暴期间在下一条放行日志末尾附带 `suppressed=N`；可通过 `[logging].rate_limit` / `[sdk.logging].rate_limit`、`SOMEIPX_LOG_RATE_LIMIT`、`someipxctl log rate-limit` 或 SDK `set_log_rate_limit` / `sx_set_log_rate_limit` 调整或设为 `off`。正文或模块名过长时会有 `truncated=true` 标记；异步队列满或写入失败导致丢日志时，系统会通过 `logging.loss` 汇总丢失条数。

### 如何快速追踪一次失败的方法调用？

一次调用会经过客户端应用、守护进程和提供端应用等多个线程，因此排查时应**先按编号追踪调用链路，再对照线程号**，不要仅凭同一毫秒内的线程日志猜测。

1. **在客户端日志定位失败操作**：在客户端应用日志中搜索 `sdk.call`，记下 `boot`（守护进程启动编号）、`session`（客户端会话编号）与 `operation`（操作编号）。若记录包含 `stage=local_admission`，说明请求在本地 SDK 内即被拒绝，直接查看同一行的错误原因即可。
2. **确认调用走的是集中通道还是本机直连**：下面第 3～5 步适用于经 `someipxd` 集中转发的调用（远端调用、Field、协作服务或尚未建立直连的本机调用）。如果该方法或事件走的是**本机直连**（可通过 `someipxctl status` 的 `direct` 字段，或调用 `method_path` / `event_path`、C99 `sx_app_method_path` / `sx_app_event_path` 确认），数据不经过守护进程，因此守护进程日志中不会出现该次调用的 `runtime.failure` 记录，`someipxctl trace` 也不会采样该调用，提供端也不会产生守护进程发起的 `sdk.callback` 状态探测记录；此时请直接对比调用端与提供端应用日志中的 `sdk.direct` 和 `sdk.call` 条目，用 `boot`、`session`、`peer`、`grant_id`、`generation` 与 `operation`（对应提供端 `trace_id`）串联排查。
3. **在守护进程日志核对最后确认的步骤（集中路径）**：在守护进程日志的 `runtime.failure` 记录中，按相同的 `boot`、`app`（客户端会话）和 `operation` 匹配条目，查看 `trace_id`（追踪编号）与 `last_confirmed`（最后确认经过的步骤，例如 `transport_write_complete` 仅表示本机已完成网络写入，不能据此认定对端已经收到）。
4. **区分“未注册方法”与“服务未就绪”（集中路径）**：若失败原因为 `no_handler`，先查看 `registered_session` 与 `registered_providing` 字段——有记录但 `registered_providing=false` 表示已有应用注册了该方法，但服务尚未满足整体就绪条件；若无此类字段则说明当时没有匹配的处理函数，可进一步按 `svc`、`inst`、`method` 与 `boot` 在 `runtime.registration` 日志中查看 `registered`、`released` 或 `session_ended` 记录。
5. **已交付本机提供端却超时，检查提供端日志（集中路径）**：按 `boot`、提供端会话和 `trace_id` 在提供端应用日志中查找 `sdk.callback`：
   - `Queued`：检查时刻回调仍在队列中等待；
   - `Running`：回调正在执行，此时应重点排查详情中 `callback_tid` 指向的业务线程（行首的 `tid` 属于执行状态检查的 SDK 线程）；
   - `Deferred`：业务代码已接管延迟回复句柄，需排查业务侧自己的异步处理；
   - `NotTracked`：检查时刻该回调在 SDK 中已不再处于追踪状态。
