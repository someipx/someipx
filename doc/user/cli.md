# someipxctl 命令行工具

[English](../en/user/cli.md) | 简体中文

[返回用户手册](README.md) · [运行与故障排查](runtime.md) · [应用 API](api.md)

部署前，用 `someipxctl config check` 离线检查配置；启动守护进程后，用 `status` 查看状态，用 `events` 回放近期内存协议事件，用 `trace` 采样请求耗时。

> [!NOTE] 职责边界
> `someipxctl` 的 `status`、`events` 与不带 `--include-direct` 的 `trace` 只读取运行状态；`security reload`、`domain pause/resume`、`log level/rate-limit/reset` 以及 `trace --include-direct` 会修改运行状态，守护进程会校验调用进程的 UID（`--admin-uid`）及可选的专用控制套接字（`--admin-socket`），不走普通的只读诊断通道。`--admin-socket` 固定为 `0600`，供 `root` 或与 `someipxd` 同 UID 的系统管理进程调用；如果需要放行其他非 root 进程（如上层状态管理或密钥管理进程），请复用主 `--socket`（配合 `--socket-mode` / `--socket-group`）并用 `--admin-uid` 指定允许的 UID。守护进程的启停与重启请通过执行管理框架（如 AUTOSAR AP `ara::exec`）、系统进程管理器（如 `systemd`）或 `SIGINT` / `SIGTERM` 信号控制。

以下命令从 SDK 包根目录执行；工具位于 `bin/`，不要求预先加入 `PATH`。

---

## 命令总览

```text
someipxctl config check FILE...
someipxctl [--socket PATH] [status]
someipxctl [--socket PATH] events [--domain DOMAIN] [--category CAT] [--limit 1..1024]
someipxctl [--socket PATH] trace SERVICE METHOD SECONDS [--include-direct]
someipxctl [--socket PATH] security reload
someipxctl [--socket PATH] domain pause DOMAIN
someipxctl [--socket PATH] domain resume DOMAIN
someipxctl [--socket PATH] log level SPEC [--filter TARGET=LEVEL ...] [--duration 1..3600]
someipxctl [--socket PATH] log rate-limit SPEC [--duration 1..3600]
someipxctl [--socket PATH] log reset
someipxctl --help
```

| 命令 / 选项 | 说明 | 默认值 / 备注 |
| --- | --- | --- |
| `config check FILE...` | 合并检查 1～64 个部署配置文件并输出格式化 JSON | 不连接守护进程；错误返回非零退出码；不输出私钥路径或 URI |
| `status`（可省略） | 获取守护进程当前完整的运行时快照（JSON 格式） | 输出到标准输出；只读操作 |
| `events [--domain D] [--category C] [--limit N]` | 导出守护进程内存环形缓冲区中最近的结构化协议事件（JSON 格式） | 只读操作；默认 `--limit 64`，容量上限 1024 条，不保存应用载荷与密钥；`category` 支持 `domain`/`sd`/`subscription`/`direct`/`tp`/`security`/`session` |
| `trace <SERVICE> <METHOD> <SECONDS> [--include-direct]` | 对指定服务与方法开启限时耗时采样 | 采样窗口 1～60 秒，结束后输出统计 JSON；默认只读，启用 `--include-direct` 时需通过 `--admin-uid` / `--admin-socket` 校验 |
| `security reload` | 原子重载全部已配置的证书、私钥与 CRL | 需通过 `--admin-uid` / `--admin-socket` 校验；成功递增上下文代次并重置现有安全连接按新上下文重建；失败原子回滚不影响旧上下文与在途连接 |
| `domain pause <DOMAIN>` | 显式暂停指定网络域的 SD 与服务通信（发出 `StopOffer`/`StopSubscribe`） | 需通过 `--admin-uid` / `--admin-socket` 校验；不影响其他域与物理网卡状态 |
| `domain resume <DOMAIN>` | 恢复先前暂停的网络域，重新进入发现、通告与订阅流程 | 需通过 `--admin-uid` / `--admin-socket` 校验；若物理网卡离线则仍等待网卡就绪 |
| `log level <SPEC> [--filter TARGET=LEVEL ...] [--duration SECONDS]` | 运行期免重启调整守护进程日志级别与模块前缀过滤 | 需通过 `--admin-uid` / `--admin-socket` 校验；可选 `--duration`（1～3600 秒）到期后自动恢复启动配置 |
| `log rate-limit <SPEC> [--duration SECONDS]` | 运行期免重启调整高频异常日志令牌桶限流（如 `off`、`default`、`20/500ms`、`protocol=30/250ms,data=10/1s`） | 需通过 `--admin-uid` / `--admin-socket` 校验；可选 `--duration`（1～3600 秒）到期后自动恢复启动配置 |
| `log reset` | 取消临时覆盖并将守护进程日志级别与限流恢复为启动配置 | 需通过 `--admin-uid` / `--admin-socket` 校验 |
| `--socket PATH` | 指定守护进程的本地 UNIX Socket（或 `--admin-socket`）路径 | 默认 `/tmp/someipxd.sock`；建议置于受控权限目录（如 `0750`/`0700`） |
| `--help` | 显示命令行帮助信息 | 打印后退出 |

---

## 部署前离线检查配置

先检查随包示例；检查自己的多文件配置时，可在命令后列出所有文件，顺序不限：

```sh
bin/someipxctl config check examples/sdk-example.toml
```

在输出结果中：
- `services` 展示本地提供服务的事件组、服务端口以及合并继承后的 `offer_timing`；
- `remote_services` 展示远端依赖配置：静态直连（`static_direct`）会列出对端地址和端口，动态发现（`wait_for_offer`）的 `ports` 在收到 Offer 前为 `null`（`configured_ports` 仅为接口参考值，不代表实际发送目的地）；
- 各域的 `discovery` 展示本域的本地 SD 端口、组播目标及 Find/订阅时序，若使用了非对称测试端口，会在 `warnings` 中提示；
- 各域的 `socket_buffers` 展示应用传输套接字缓冲区的请求值；`null` 表示由操作系统管理。此处不读取内核实际采用的大小。
- 各域的 `tcp_keepalive`、`multicast_ttl` 与 `tp_separation_time_us` 展示已校验生效的死链检测、组播跳数及 TP 片间间隔设置。
- 各域的 `qos` 与各服务的 `qos` 展示合并继承后的 `dscp` 和 `so_priority` 设置（`discovery`、`udp`、`tcp`）。

该命令仅校验 TOML 语法、跨文件引用和配置冲突，不打开套接字，也不检查本机网卡或加载证书；实际端口占用与证书可用性将在守护进程加载配置时检查。

## 常用命令示例

### 1. 查看守护进程运行状态

直接运行 `status` 命令（或省略子命令）获取当前快照：

```sh
bin/someipxctl --socket /tmp/someipxd.sock status
```

#### 配合 jq 提取关键字段
输出顶层为 `Ok.Snapshot.value` 结构。在集成或测试脚本中，可以用 `jq` 提取常用状态字段：

```sh
# 检查核心组件与事件循环是否正常就绪
bin/someipxctl status | jq -e '.Ok.Snapshot.value.core_ready == true'

# 查看当前连接的应用会话数及在途未完成请求数
bin/someipxctl status | jq '.Ok.Snapshot.value | {applications, pending_calls}'

# 查看各网络域当前的网卡绑定与在线状态
bin/someipxctl status | jq '.Ok.Snapshot.value.diagnostics.domains'
```

---

### 2. 按服务和方法进行分段耗时追踪（`trace`）

排查性能或高延迟问题时，不用修改应用代码或开启 Debug 日志，可以直接在服务端启动限时采样：

```sh
# 对服务 0x6a61 的方法 1 开启 10 秒的耗时追踪（默认只读，不改动直连路由）
bin/someipxctl --socket /tmp/someipxd.sock trace 0x6a61 1 10 > trace.json

# 限时暂停目标服务的本机方法直连，将其纳入 local 分段耗时采样（需要管理权限；若配置了 --admin-socket 须连接该套接字）
bin/someipxctl --socket /tmp/someipxd-admin.sock trace 0x6a61 1 10 --include-direct > trace.json
```

参数支持十进制或 `0x` 前缀的十六进制。采样期间不改动应用代码即可计时。到期后，工具将输出包含分位数及最慢请求详情的统计结果：

```sh
jq '.Ok.Snapshot.value | {complete, incomplete, dropped, stages_us, slowest}' trace.json
```

#### 关键输出指标解读
- `complete`：成功走完所有阶段的完整请求数。
- `incomplete`：采样窗口结束时仍未处理完成、或阶段缺失的在途请求数。
- `dropped`：超过对应类别的采样上限（4096 条记录）后未记录的请求数。

顶层统计表示网络入站请求；`local` 另报同一守护进程内**经守护进程集中数据通道转发**并由本机 SDK 提供者处理的调用。两类各有独立采样上限。本机计时从 daemon 开始处理请求到结果进入调用方 IPC 队列，不包含调用方收到结果或运行回调的时间；不能把这个数当成应用测到的端到端延迟。

> [!NOTE] 本机直连调用与 `--include-direct` 限时采样
> 默认情况下，走本机直连（`socketpair`）的方法调用不经过 `someipxd` 守护进程，不会计入 `local` 统计。如果需要在不修改、不重编应用的前提下临时采样这类调用的分段耗时，可追加 `--include-direct`：
> - `--include-direct` 会临时改变运行期直连路由，因此受 `--admin-uid`、可选 `--admin-socket` 及 `Authorizer` 校验约束，未授权调用返回 `NotOwner`，并在主连接满载时仍可通过保留槽或 `--admin-socket` 执行；
> - 采样窗口开启时，守护进程暂停目标 `service_id` 的新方法直连签发并直接撤销其活跃方法直连授权（关闭对应 `socketpair`，在途直连调用按连接关闭正常结束，不影响事件直连），使新发起的本机调用切回集中通道并进入 `local` 分段统计；
> - 无论窗口正常到期还是 `someipxctl` 提前断开（如 `SIGINT`/`SIGKILL`），守护进程均在窗口销毁时自动解除暂停并重新下发直连授权，使应用自动恢复 `DirectOnline`，并在内存事件记录器（`events --category direct`）中记录 `trace_pause` / `trace_resume` 事件；
> - 若不启用 `--include-direct`，仍可通过 `someipxctl status` 查看 `direct.active_grants`，或在应用日志 `sdk.direct` / `sdk.call` 中排查直连路径。

- `stages_us`：对完整请求统计的 P50、P95、P99 分段耗时（单位：微秒）。
- `slowest`：总耗时最长的前 8 个请求明细，包含各分段的具体耗时。

#### 分段计时边界说明

```mermaid
flowchart LR
    NetRecv["网络接收"] -->|receive_to_ipc| DaemonIPC["daemon 写入 IPC"]
    DaemonIPC -->|ipc_to_sdk| SDKDec["SDK 解码"]
    SDKDec -->|sdk_to_callback| AppCB["应用回调"]
    AppCB -->|callback_to_submit| RespSub["提交回复"]
    RespSub -->|submit_to_write| SDKWrite["SDK 写入 IPC"]
    SDKWrite -->|write_to_daemon| DaemonRecv["daemon 核对回复"]
    DaemonRecv -->|daemon_to_writer| NetQueue["网络写队列"]
    NetQueue -->|network_write| NetSent["网络发送完成"]
```

| 阶段字段名 | 计时起点与终点 | 常见性能瓶颈分析 |
| --- | --- | --- |
| `receive_to_ipc` | 从网络层读取完整数据帧（含 TP 分片组包），到 daemon 准备写入本地 IPC | 网络反序列化、大报文 TP 重组或本地 IPC 队列拥塞 |
| `ipc_to_sdk` | daemon 写入 IPC 到 SDK 完成 IPC 帧解码 | 进程间通信调度延迟或 CPU 抢占 |
| `sdk_to_callback` | SDK 接收完成到开始调用应用回调函数 | SDK 内部应用回调通道繁忙 |
| `callback_to_submit` | 应用回调函数开始执行，到应用提交响应（含延迟回复处理） | **最常见的瓶颈**：应用逻辑计算慢、同步文件 I/O 或阻塞等待外部外设 |
| `submit_to_write` | 应用提交回复到 SDK 开始向 IPC 发送 | SDK 内部结果编码与排队耗时 |
| `write_to_daemon` | SDK 写入 IPC 到 daemon 接收并核实回复归属 | 本地 IPC 写入调度 |
| `daemon_to_writer` | daemon 确认回复到移交网络发送任务 | daemon 内部网络路由分发 |
| `network_write` | 网络发送任务开始到套接字写入成功 | 底层网络物理链路拥塞或对端 TCP 窗口已满 |

---

### 3. 导出内存协议事件回放（`events`）

守护进程在内存中维护固定容量的环形事件记录器（最多 1024 条，零磁盘写入，不记录应用载荷或密钥），持续捕获域启停与网卡变化、服务可用性迁移、SD 对端重启、订阅状态变化、直连授权/撤销、TP 重组失败及 TLS/DTLS 证书重载与握手告警。即使当时未开启磁盘日志或已过日志轮转窗口，也能即时按域或类别回放现场：

```sh
# 导出最近 100 条结构化协议事件
bin/someipxctl --socket /tmp/someipxd.sock events --limit 100

# 仅查看 vehicle_ethernet 域的安全与服务发现事件
bin/someipxctl events --domain vehicle_ethernet --category security --limit 50
bin/someipxctl events --domain vehicle_ethernet --category sd --limit 50
```

返回结果包含总记录数（`recorded_total`）、环形缓冲区因覆盖淘汰的条数（`overwritten_total`）以及按序号升序排列的 `events` 数组，每条事件均携带系统壁钟毫秒（`wall_unix_ms`）与节点单调毫秒（`mono_ms`）双时间戳。

---

## 状态快照输出字段参考

`status` 命令输出的快照结构反映当前节点的运行状态：

| 字段路径（基于 `.value`） | 含义与排查关注点 |
| --- | --- |
| `alive` / `core_ready` | 守护进程与核心通信循环是否就绪 |
| `health.tasks` | 网络工作线程、服务发现线程及事件循环的活跃状态 |
| `applications` | 当前已接入的本地应用会话数量 |
| `resources` | 当前系统内已登记的服务、订阅与 Field 对象总数 |
| `pending_calls` | 当前全系统处于在途等待响应的方法调用数 |
| `connections.active[].datagram_retained_bytes` | 该数据报接收端仍占用的字节数，含未收齐的 TP 分片及其管理开销，也含已交付但尚未释放的载荷。`0` 表示已释放；`null` 表示该连接未测量此项 |
| `connections.metrics` | 守护进程生命周期累计的连接与传输统计，重点关注 `tp_timeouts`（重组超时）、`tp_session_superseded`（同客户端同方法被新会话覆盖）、`tp_resource_rejections`（重组容量拒绝）与 `tp_invalid_segments`（非法分片） |
| `connections.recent_tp_failures` | 最近最多 64 条 TP 重组失败明细（含时间、连接编号、对端地址、服务、方法、Session ID 及失败原因） |
| `capacity` | 各类队列容量上限与当前用量，用于定位资源耗尽问题 |
| `capacity.registrations_used` / `capacity.centralized_calls_bytes_used` | 当前已用注册句柄数与集中调用、排队发布共用的已用字节。分片还可持有可复用的租借余额。 |
| `objects.applications[].retained_field_bytes` | 当前 Field 值的字节数，每个值含 128 B 开销，已包含在该应用的 `centralized_memory_bytes` 中。替换后仍有切片引用时，旧值可能继续占用会话额度。 |
| `diagnostics.domains` | 各网络域的物理网卡、IP 地址、端口及离线状态 |
| `diagnostics.services` | 本机已提供服务的就绪状态、版本及关联应用 |
| `diagnostics.remote_services` | 远端服务的发现与路由绑定状态 |
| `diagnostics.runtime_lock` | 守护进程运行时状态分片锁的累计调用、争用次数、等待与持有纳秒数汇总及按分片明细（`shards`） |
