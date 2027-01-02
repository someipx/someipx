# 配置参考指南（schema_version = 1）

[English](../en/user/configuration.md) | 简体中文

[返回用户手册](README.md) · [应用 API](api.md) · [运行与故障排查](runtime.md)

someipx 使用 TOML 格式定义网络域、服务接口、对端拓扑及安全证书。配置既可以在守护进程（`someipxd`）启动时整体加载，也可以在应用初始化接入时提交自身需要的声明。部署前可用 [`someipxctl config check FILE...`](cli.md#部署前离线检查配置) 合并检查这些文件。

---

## 典型配置模板

如果对端会发送服务通告（Offer），客户端只需声明要用的服务和成员；如果没有服务发现（SD），则要写明对端的地址和端口。

### 模板 1：本地回环开发与调试模板
适用于本节点开发测试。使用回环接口（macOS 为 `lo0`，Linux 为 `lo`），开启基础的服务发现与 UDP 方法调用。

```toml
schema_version = 1

# 1. 网络域定义
[[domains]]
name = "local"
interface = "lo0"           # Linux 环境请替换为 "lo"
address = "127.0.0.1"

# 服务发现（SOME/IP-SD）组播配置
[domains.discovery]
target = "224.224.224.245:30490"

# 2. 本地提供服务声明
[[services]]
domain = "local"
service_id = 0x1234
instance_id = 1
major = 1
minor = 0
udp_port = 30501

[[services.methods]]
id = 1
transport = "udp"
fire_and_forget = false     # 请求-响应（RR）方法

[[services.events]]
id = 0x8001
transport = "udp"
groups = [1]
```

### 模板 2：跨 ECU 以太网通信与安全传输模板
适用于两台 ECU 之间的实际以太网通信，包含 TCP 传输与 TLS 加密通道。

```toml
schema_version = 1

[[domains]]
name = "vehicle_ethernet"
interface = "eth0"
address = "192.168.1.10"
client_id_prefix = { value = 0x12, bits = 8 } # 固定高 8 位为 0x12，低 8 位由 daemon 分配

# 安全材料配置
[[security_profiles]]
name = "tls_profile"
trust_file = "/etc/someipx/certs/ca.pem"
certificate_file = "/etc/someipx/certs/node.crt"
private_key_file = "/etc/someipx/certs/node.key"
server_name = "ecu.vehicle.local"

# 本地提供的 TLS 服务
[[services]]
domain = "vehicle_ethernet"
service_id = 0x5678
instance_id = 1
major = 1
tcp_port = 30601
security = "tls_profile"

[[services.methods]]
id = 1
transport = "tls"
fire_and_forget = false

# 远端依赖的服务定义
[[remote_services]]
address = "192.168.1.20"
domain = "vehicle_ethernet"
service_id = 0x9abc
instance_id = 1
major = 1
tcp_port = 30602
security = "tls_profile"
[[remote_services.methods]]
id = 1
transport = "tls"
```

---

## 规则与生命周期

1. **整体合并与冲突校验**：daemon 支持通过多次 `--config FILE` 加载多份配置文件，应用在调用 `Application::connect` 时也会提交自己的配置。系统在内存中将所有配置合并后做统一完整性校验。如果同一键名在不同文件中存在定义冲突，系统会报错并拒绝启动，**不采用后加载覆盖先加载的做法**。
2. **严格的 Schema 检查**：配置文件使用 UTF-8 编码。所有顶层与子表结构均拒绝未知字段，任何拼写错误（例如多写或错写键名）都会在解析时直接报错，避免隐式缺陷。
3. **网络端口预留**：配置生效时，daemon 会向操作系统实际申请并绑定配置中的网络端点。如果端口已被第三方进程占用，配置将整体失败并回滚。
4. **路径解析约定**：配置文件中涉及的安全证书（`trust_file`、`certificate_file` 等）由 daemon 进程打开。为了避免相对路径因不同运行目录产生歧义，目标 ECU 部署建议使用绝对路径。

---

## 节点日志配置

启动日志参数直接写在统一的部署配置文件（`schema_version = 1`）中，由 `someipxctl config check` 离线校验。未配置时，`someipxd` 与 Rust/C SDK 默认将结构化单行日志直接输出到标准错误（`stderr`），不隐式创建本地日志文件或后台日志线程：

- **守护进程配置（`[logging]`）**：直接写在 `someipxd --config <文件>` 加载的统一配置文件中（仅部署文件生效；应用通过 IPC 附带的顶层 `[logging]` 不会影响守护进程，可安全共享同一份配置文件）：

```toml
[logging]
level = "info"                              # off | error | warn | info | debug | trace
filters = { "network.sd" = "debug" }        # 按模块前缀覆盖级别
file = "/var/log/someipx/someipxd.log"      # 可选；不设则输出到 stderr
max_bytes = 16777216                        # 可选；单文件轮转上限（最小 64 KiB，须配合 file）
keep_files = 3                              # 可选；保留轮转文件数 1..64（须配合 file）
rate_limit = "protocol=20/500ms,data=10/1s" # 可选；支持 off / default / BURST/INTERVAL
```

- **应用侧配置（`[sdk.logging]`）**：放在应用配置文件已有的 `[sdk]` 表下（字段与 `[logging]` 完全相同），由 SDK 本地解析并自动剥离，不发给守护进程；若应用已通过代码注册外部日志回调，`[sdk.logging].file` 不会覆盖外部回调。
- **环境变量临时覆盖**：`SOMEIPX_LOG`（如 `SOMEIPX_LOG=warn,network.sd=debug,sdk.call=trace`）与 `SOMEIPX_LOG_RATE_LIMIT`（如 `off` 或 `protocol=30/250ms,data=10/1s`）优先于配置文件，便于临时排查。
- **运行期动态调整与外部接入**：守护进程运行期间可通过 `someipxctl log level` / `log rate-limit` / `log reset` 免重启调整；Rust 应用可通过 `set_log_handler` / `use_rust_log_facade` / `set_log_file` / `set_log_level` / `set_log_filter` / `set_log_rate_limit`，C 应用可通过 `sx_set_log_handler` / `sx_set_log_file` / `sx_set_log_level` / `sx_set_log_filter` / `sx_set_log_rate_limit` 接入 `ara::log`、DLT、QNX `slog2`、上位机界面或显式轮转文件（见[应用 API](api.md#嵌入式钩子接口rust-与-c)）。
- 更多日志格式与排查步骤请参阅[运行与故障排查](runtime.md#日志与故障信息)。

---

## 核心配置结构参考

### 1. 网络域：`[[domains]]`

| 字段 | 类型 | 必填/默认 | 说明与约束 |
| --- | --- | --- | --- |
| `name` | 字符串 | 必填 | 网络域的唯一标识名（如 `"can_gw"`、`"infotainment"`），在服务定义中引用 |
| `interface` | 字符串 | 必填 | 绑定的操作系统网卡名称。使用 VLAN 时，先在操作系统配置子接口，再填写其名称（如 `eth0.100`）和该接口的本地地址 |
| `address` | 字符串 | 必填 | 该网卡上的本地单播 IPv4/IPv6 地址 |
| `client_id_prefix` | 表 | `{ value = 0, bits = 0 }` | 分配给该域的 Client ID 高位前缀，用于整车多 ECU 间的 Client ID 空间隔离 |
| `tp_reassembly_timeout_ms`| 整数 | 1000 | 接收 UDP TP 分片时等待新片段的超时时限（毫秒） |
| `tp_separation_time_us` | 整数 | 0 | 发送 UDP/DTLS TP 分片时的片间最小发送间隔（微秒，0～1000000，对应 `PRS_SOMEIP_00731`）；设为 `0` 时不限速并启用批量发送 |
| `multicast_ttl` | 整数 | 可选 | 该域组播发送跳数上限（`1..=255`，映射 IPv4 `IP_MULTICAST_TTL` / IPv6 `IPV6_MULTICAST_HOPS`）；省略时沿用操作系统默认值 |
| `discovery` | 表 | 可选 | 域内服务发现（SOME/IP-SD）配置，省略时表示纯静态通信 |
| `socket_buffers` | 表 | 可选 | 请求操作系统为应用传输套接字设置的发送和接收缓冲区大小 |
| `tcp_keepalive` | 表 | 可选 | TCP/TLS 连接保活探测参数与可选 Linux `TCP_USER_TIMEOUT` 死链超时 |
| `qos` | 表 | 可选 | 域级 DSCP 与 Linux `SO_PRIORITY` 默认 QoS 标记 |

#### `[domains.socket_buffers]` 应用传输套接字缓冲区

如果 UDP 流量在短时突发下出现内核接收队列丢包，可在对应网络域增大接收缓冲区。例如，只将该域的 UDP 接收缓冲区请求设为 2 MiB：

```toml
[domains.socket_buffers]
udp_receive_bytes = 2097152
```

| 字段 | 省略时 | 适用范围 |
| --- | --- | --- |
| `udp_receive_bytes` | 请求 1 MiB | UDP/DTLS 接收，包括数据组播 |
| `udp_send_bytes` | 请求 1 MiB | UDP/DTLS 发送 |
| `tcp_receive_bytes` | 由操作系统管理 | TCP/TLS 接收 |
| `tcp_send_bytes` | 由操作系统管理 | TCP/TLS 发送 |

每项都可单独设置，范围为 1～2147483647 字节。请求值适用于每个套接字；连接较多时，增大缓冲区可能增加内核内存用量。实际大小由操作系统决定，可能与请求值不同；如果系统拒绝设置，相应端点或连接无法建立。部署配置修改后，重启守护进程以重新创建套接字。该表不影响服务发现（SD）、本地 IPC 或 SOME/IP 的报文与分片策略。

部署前运行 [`someipxctl config check`](cli.md#部署前离线检查配置)，查看各网络域的请求值。TCP 字段显示 `null` 表示不设置该方向的大小，仍由操作系统管理。

启动后用 [运行诊断](runtime.md#udp-socket-diagnostics) 核对应用 UDP/DTLS 端点实际获得的缓冲区。

如果应用使用守护进程已加载的网络域，服务声明通过 `domain` 引用它即可。若多个文件都定义同名网络域，缓冲区设置也必须一致。

#### `[domains.tcp_keepalive]` TCP/TLS 死链检测

用于缩短对端 ECU 静默断电或物理链路中断时的 TCP/TLS 连接感知时间，同时适用于服务端接收连接和客户端主动连接：

```toml
[domains.tcp_keepalive]
enabled = true
idle_secs = 5            # 空闲后首次发送保活探测的秒数（1..=86400）
interval_secs = 2        # 两次探测之间的间隔秒数（1..=86400）
probes = 3               # 判定断链前的最大探测次数（1..=127）
user_timeout_ms = 10000  # 可选（仅 Linux）：TCP_USER_TIMEOUT（1..=86400000 毫秒）
```

省略该表时关闭协议栈主动设置（保留操作系统默认）。设置 `idle_secs`、`interval_secs` 或 `probes` 时须开启 `enabled = true`；`user_timeout_ms` 可独立配置（即使 `enabled = false`），并作用于该域的全部 TCP/TLS 套接字。在非 Linux 平台上设置 `user_timeout_ms` 会明确返回 `Unsupported`，不会静默忽略。

#### 组播跳数（`multicast_ttl`）与 TP 片间发送节流（`tp_separation_time_us`）

- **`multicast_ttl`**（`1..=255`，可选）：统一作用于该域的 SOME/IP-SD 组播套接字与 UDP/DTLS 数据组播发送套接字，分别设置 IPv4 `IP_MULTICAST_TTL` 或 IPv6 `IPV6_MULTICAST_HOPS`。需要限制组播仅在本地二层网段内传播时可设为 `1`，跨三层车载网关转发时可按实际跳数调整。
- **`tp_separation_time_us`**（`0..=1000000`，默认 `0`）：按 `PRS_SOMEIP_00731` 在发送多片 UDP/DTLS SOME/IP-TP 报文时于相邻分片之间插入最小发送间隔（微秒），避免高速 ECU 瞬时突发打满低算力或小缓冲接收端。支持在 `[[domains]]`、`[[services]]` / `[[remote_services]]` 以及各自的 UDP/DTLS `methods` / `events` 上逐级覆盖（优先级：`member > service > domain`，纯 TCP/TLS 服务或成员设置该项将被拒绝）。共享同一 UDP/DTLS 端口或客户端关联的不同服务/成员可配置不同值，且慢速节流报文不会阻塞共享队列中 `0 µs` 的全速报文（保持 `0` 时在 Linux 上继续启用 `sendmmsg` 批量提交）。

#### `[domains.qos]` 与服务级 `[services.qos]` 以太网 QoS

支持按网络域为 SD 控制面与数据传输面分别配置 `dscp`（`0..=63`，映射至 IPv4 `IP_TOS` / IPv6 `IPV6_TCLASS` 的高 6 位 `dscp << 2`）以及 `so_priority`（`0..=2147483647`，Linux 经 `SO_PRIORITY` 映射至 802.1Q VLAN PCP）。在非 Linux 平台上设置 `so_priority` 会明确返回 `Unsupported`，不会静默忽略。

```toml
[domains.qos.discovery]
dscp = 48
so_priority = 6

[domains.qos.transport]
dscp = 26
so_priority = 3

[domains.qos.udp]
dscp = 34 # 覆盖 transport.dscp，仍继承 so_priority = 3
```

服务契约可配置可选 `[services.qos]` 或 `[remote_services.qos]` 覆盖所属域的对应传输默认值。同一网络域内共享同一服务端口的多个提供端服务必须具有相同的有效 QoS，否则配置校验拒绝冲突；出站客户端按有效 QoS 隔离底层物理连接。

#### `[domains.discovery]` 服务发现与订阅地址

`target` 是与本地地址同族的组播地址和目的端口。默认情况下，守护进程也在这个端口收发 SD 报文。仅在测试需要不同的本地端口时设置 `local_port`；两个端口的范围都是 1～65535。若两者不同，守护进程和离线检查工具都会报告非标准端口警告，但允许使用。省略 `find` 时，客户端等待 Offer，不主动发送 Find。

默认情况下，提供端只接受订阅者把事件发往该订阅报文的来源 IP；数据端口仍由订阅指定。如果测试仪从一个地址订阅，却在另一个地址接收通知，把第二个地址填入本域的 `allowed_subscriber_addresses`。填写具体 IP，不填写端口、网段或通配符。地址须与本域同族，不能是提供端自己的地址、未指定地址或 IPv4 广播地址。若允许客户端指定组播接收地址，也要逐个列出；服务本身配置的固定组播地址不需要再列一次。

```toml
[domains.discovery]
target = "239.255.43.78:30490"
allowed_subscriber_addresses = ["192.0.2.42"] # 仅在该地址确实用于接收事件时填写

[domains.discovery.offer]
initial_delay_min_ms = 0
initial_delay_max_ms = 100     # 初始随机等待上限
cyclic_offer_ms = 1000         # 稳定期周期广播间隔（毫秒，0..=86400000；设为 0 时主阶段仅被动响应 FindService）

[domains.discovery.find]
initial_delay_min_ms = 0
initial_delay_max_ms = 100

[domains.discovery.subscription]
retry_delay_ms = 500           # 订阅未收到 ACK 时的重试间隔
retry_max = 3                  # 最大重试次数
```

#### `[domains.protocol]` 网络域协议互操作选项
<a id="网络域协议互操作选项"></a>

为兼顾 TC8 互操作检查，默认接收策略相对 R24-11 严格模式略有放宽；需要严格遵循 R24-11 时可在域配置中显式切换：
- `find_without_unicast_flag`：收到 Unicast Flag 为 `0` 的 Find 时的处理方式。默认 `"multicast_reply"`（组播回复 Offer）；设为 `"ignore"` 时按 R24-11 规范（`PRS_SOMEIPSD_00843`）忽略。
- `someip_receive_return_code`：解析非 SD 报文返回码的方式。默认 `"low_6_bits"`（忽略最高两位）；设为 `"full_byte"` 时按 R24-11 规范（`PRS_SOMEIP_00187`）校验完整 8 位字节。

```toml
[domains.protocol]
find_without_unicast_flag = "ignore"
someip_receive_return_code = "full_byte"
```

---

### 2. 本地服务：`[[services]]`

| 字段 | 类型 | 必填/默认 | 说明 |
| --- | --- | --- | --- |
| `domain` | 字符串 | 必填 | 所属网络域的名称 |
| `service_id` | 整数 | 必填 | 服务 ID，1～65533 |
| `instance_id` | 整数 | 必填 | 实例 ID，1～65534 |
| `major` | 整数 | 必填 | 主版本号，0～254 |
| `minor` | 整数 | 0 | 服务次版本号 |
| `udp_port` | 整数 | 可选 | 该服务绑定的 UDP 监听端口（使用 UDP/DTLS 时必填） |
| `tcp_port` | 整数 | 可选 | 该服务绑定的 TCP 监听端口（使用 TCP/TLS 时必填） |
| `ttl_seconds` | 整数 | 3 | 服务 Offer 的有效时长（秒） |
| `security` | 字符串 | 可选 | 引用已定义的安全配置文件名（使用 TLS/DTLS 时必填） |
| `groups` | 整数数组 | 从事件推导 | 每个事件在自己的 `groups` 中列出所属组；Field 的通知沿用其事件的组 |
| `methods` | 表数组 | 空 | 方法声明列表 |
| `events` | 表数组 | 空 | 事件声明列表 |
| `fields` | 表数组 | 空 | Field 声明列表 |
| `offer_timing` | 表 | 域的 `discovery.offer` | 按字段覆盖域的 Offer 时序（支持 `cyclic_offer_ms = 0`） |
| `tp_separation_time_us` | 整数 | 域默认值 | 可选，服务级 UDP/DTLS TP 片间最小间隔（0～1000000 微秒，纯 TCP/TLS 服务禁止设置） |
| `multicast_groups` | 表数组 | 空 | 按事件组指定组播目的端点和阈值 |
| `static_subscribers` | 表数组 | 空 | 按事件组指定静态通知目标 |

通常只需填写各事件的 `groups`。如显式填写服务顶层的 `groups`，它必须与事件所引用的组完全一致，且不能重复。Field 的通知计入它引用的事件所在的组。静态组播地址不是组成员，不能用来声明空组。

只想改变某个服务的通告周期时，在该服务下写：

```toml
[services.offer_timing]
cyclic_offer_ms = 1500
```

初始等待、重复次数和响应等待仍取域的 `discovery.offer` 设置；域内也没写的字段才取内置默认值。启用 SD 时：
- 当最终生效的 `cyclic_offer_ms > 0` 时，服务的 `ttl_seconds × 1000` 不能小于 `cyclic_offer_ms`（`PRS_SOMEIPSD_00356`）；
- 当最终生效的 `cyclic_offer_ms = 0`（`PRS_SOMEIPSD_00421` / `00422`，完成 Initial Wait 与 Repetition Phase 后进入主阶段不再发送周期组播 Offer，仅被动响应 `FindService`）时，服务的 `ttl_seconds` 必须配置为无限租约 `16777215`（`0xFFFFFF`），防止消费端在无周期续告时租约静默过期。

#### 自动 TP（传输分片）说明
所有基于 UDP/DTLS 的方法、事件和 Field 访问均在协议栈内部自动启用 TP（SOME/IP-TP）支持。
- **发送端**：应用提交完整应用载荷。如果数据小于等于 1400 字节，SDK 直接发送单包 UDP；如果超过 1400 字节，底层自动拆分为每片 1392 字节的 TP 分段传输。
- **接收端**：底层重组器自动处理乱序与片段补齐，重组成完整报文后再交由应用处理。
- **默认零配置，按需细粒度节流**：无需手动配置 MTU、TP 开关或分片大小；若对端接收缓冲受限，可在 `[[domains]]`、`[[services]]` / `[[remote_services]]` 或具体 UDP/DTLS `methods` / `events` 上配置 `tp_separation_time_us`（`member > service > domain`）控制片间最小发送间隔，共享端口的不同服务可设置不同间隔且互不阻塞。

#### `[[services.fields]]` 字段定义
```toml
[[services.fields]]
getter = 2                    # 引用的 RR Method ID（可选）
setter = 3                    # 引用的 RR Method ID（可选）
notifier = 0x8002             # 引用的 Event ID（可选）
```
- 每个 Field 至少提供 getter、setter、notifier 中的一种访问能力。
- SDK 用方法 ID 或事件 ID 操作 Field。如果希望配置更易读，可以填写 `name`；已填写的名称必须非空，在同一服务内唯一。

---

#### 给成员启用端到端保护

例如，客户端需要校验一个允许大载荷的 UDP 方法，并区分多个客户端的响应：

```toml
[[remote_services.methods]]
id = 1
transport = "udp"

[remote_services.methods.e2e]
profile = "p07m"
data_id = 0x00010001
source_id = 17
min_data_length = 192
max_data_length = 524288
max_delta_counter = 1
```

这些参数由应用侧 SDK 在发送前保护、接收后校验，同样覆盖远端网络通信和本节点本地通信（包括本地直连通道），不需要为 IPC 单独配置 Profile。提供端在 `services.methods.e2e` 中填写相同的线上格式。每个发送请求的客户端使用自己的 28 位 `source_id`；服务端从收到的请求取得它。示例的长度范围是 **24 字节至 64 KiB，包括保护头**。长度和 `offset` 的单位都是位，必须按字节对齐。本例使用方法专用 Profile：偏移从载荷起点计算，默认为 0。普通 Profile 的偏移和长度则从 Client ID 开始计算。默认偏移是 64 位；显式值必须至少为 64 且是 8 的倍数。例如 P04 有 12 字节保护头，保护 1 字节应用值时，`data_length = 168`（8 字节 SOME/IP 头字段 + 12 字节保护头 + 1 字节应用数据）。两类 Profile 按默认偏移发送时，保护头都紧跟 Return Code，但 CRC 覆盖范围不同，见[标准遵循](../standards.md#4-e2e-保护范围)。

- **Profile**：普通成员可选 `p04`、`p05`、`p06`、`p07`、`p08`、`p11`、`p22`、`p44`。方法还可选 `p04m`、`p07m`、`p08m`、`p44m`。事件不能使用方法 Profile。
- **数据标识**：P22 使用 `data_id_list`（按计数器索引的 16 个字节），不填 `data_id`。P11 除 `data_id` 外还要选 `data_id_mode = "both"`（16 位标识）或 `"nibble"`（12 位，其中四位随帧发送）。这两个小载荷 Profile 均为头部保留两个整字节。
- **长度与序号**：固定长度用 `data_length`，可变长度用 `min_data_length` 和 `max_data_length`，两种写法不能混用。P05、P11、P22 为固定长度。方法长度范围须容纳请求、正常响应及应用错误详情。`max_delta_counter` 是两个连续有效报文间允许的最大计数器差。
- **接收策略**：方法默认 `on_error = "reply"`，校验失败时不调用处理者；单向请求不发送错误回复。`"deliver"` 让处理者收到应用载荷字节和校验状态。若请求完整性检查失败，没有可信的回复计数器，服务端返回不带载荷的 E_E2E。如果固定长度或偏移不允许保护空的错误详情，自动回复保留对应的 E2E 返回码，但不带保护头。
- **连续接收状态**：需要监测多次检查结果时，在 `e2e.state_machine` 中填写每个状态的 `window_size_*`、`min_ok_state_*` 和 `max_error_state_*`（后缀为 `init`、`valid`、`invalid`）。窗口是检查次数；成功数下限和错误数上限之和不能超过对应窗口。可选布尔值 `clear_to_invalid`、`transit_to_invalid_extended`、`combined_no_data_init_count` 分别控制进入 Invalid 时清空历史、在初始化期限内提前判定失败、合并 NoData 与 Init 的计数。省略整个状态机时只返回单帧结果。

事件和 Field 的声明分别放在 `events.e2e`、`fields.e2e` 中，提供和消费两侧写法一致。Field 可共用一个声明，也可直接在 Getter、Setter、Notifier 引用的成员上分别声明，不能重复填写。用 `someipxctl config check FILE...` 查看每个成员的保护范围（`protected_region`）、实际生效的偏移、长度范围及客户端来源标识。

### 3. 远端服务依赖：`[[remote_services]]`

在启用了 SD 的 `local` 域，以下客户端只使用 UDP 方法 1。它没有静态路由：收到版本兼容、包含 UDP 端点的 Offer 后，才会向通告的地址和端口发送请求。

```toml
[[remote_services]]
domain = "local"
service_id = 0x1234
instance_id = 1
major = 1
minor = 0
methods = [{ id = 1, transport = "udp" }]
```

`minor` 是客户端接受的最低次版本，默认是 0。客户端用与本地服务相同的方式声明 `methods`、`events`、`fields` 和 `groups`；`ttl_seconds` 指动态订阅的有效期。

未启用 SD 时，必须填写对端单播 `address` 及对应传输的 `udp_port` 或 `tcp_port`（如上面的跨 ECU 模板所示）。启用 SD 时，动态消费方无需填写这些端点信息；若接口模板中保留了参考端口，系统也不会在收到兼容 Offer 前按参考端口发起调用，而是以 Offer 通告的地址与端口为准。若配置了静态通知接收端点（`static_subscription`），则仍需指定对端地址和端口。由于通知周期、组播分发和静态订阅列表均由提供端决定，`offer_timing`、`multicast_groups` 和 `static_subscribers` 只能写在 `[[services]]` 中。

---

### 4. 安全配置：`[[security_profiles]]`

用于定义 TLS（基于 TCP）与 DTLS（基于 UDP）的加密通信凭证：

```toml
[[security_profiles]]
name = "profile_ecu_sec"
trust_file = "/etc/someipx/certs/ca.pem"               # 信任的 CA 根证书
server_name = "gateway.ecu.internal"                  # 对端身份验证主机名
crl_file = "/etc/someipx/certs/issuer.crl"            # 可选：签发方 CA 发布的吊销列表
certificate_file = "/etc/someipx/certs/node.crt"      # 提供服务或开启 mTLS 时使用的证书链
private_key_file = "/etc/someipx/certs/node.key"      # 本地无密码私钥（与 private_key_uri 互斥）
# private_key_uri = "pkcs11:token=ecu;object=someip"  # 可选：OpenSSL 3 OSSL_STORE URI
# openssl_providers = ["pkcs11"]                      # 可选：额外加载的 OpenSSL 3 Provider（最多 16 个）
# openssl_property_query = "?provider=pkcs11"         # 可选：OSSL_STORE 算法属性查询
require_client_auth = true                            # 可选：服务端强制双向认证（mTLS）
allowed_client_names = ["client-a.ecu.internal"]      # 可选：仅 require_client_auth=true 时允许的客户端 SAN/主机名/IP
handshake_timeout_ms = 5000                           # 握手超时限制（毫秒）
```

消费端始终检查服务端证书的信任链、有效期和名称。开启 `require_client_auth` 后，必须同时配置服务端身份（`certificate_file` 及 `private_key_file` 或 `private_key_uri`），服务端在 TLS 与 DTLS 上同样强制校验客户端证书、信任链、有效期、可选 CRL 及 `allowed_client_names`。`private_key_uri` 通过 OpenSSL 3 原生 `OSSL_STORE` 在严格非交互模式（`UI_null`）下打开私钥，适合对接 Provider 托管密钥或 PKCS#11 HSM，且与 `private_key_file` 互斥；使用 `file:` scheme 时同样强制执行普通文件校验（拒绝 FIFO 管道、设备文件、目录与非本地 authority）及 4 MiB 大小上限。设置 `crl_file` 后，文件应是单份 PEM 格式的证书吊销列表；文件不可读或格式错误会使配置被拒绝或重载回滚。轮换证书、CA 或吊销列表时，可向 `someipxd` 发送 `SIGHUP` 或执行 [`someipxctl security reload`](cli.md) 触发原子在线更新：重载成功会递增上下文代次并重置现有安全连接、按新上下文重建；仅在重载失败回滚时保持旧上下文与在途连接不受影响。

> [!CAUTION] 安全约束
> - 证书和私钥文件必须是普通文件，且权限建议设为 `0600`。系统拒绝 FIFO 管道或设备文件。
> - 私钥文件不得设置交互式密码保护，守护进程启动时不支持终端输入交互。
> - 如果 TLS/DTLS 握手失败，**系统会直接中断连接，不会降级或回退到明文传输**。

### 5. 守护进程部署期资源上限与单应用防饿死配额：`[runtime]`

仅允许在 `someipxd` 启动部署配置中声明可选顶层 `[runtime]` 表，用于按 ECU 内存预算约束全局及单本地应用会话在集中数据通道上的资源占用。**任何本地应用在接入（`Attach`）时提交包含 `[runtime]` 的配置都会被明确拒绝**（不受 `--lock-platform-config` 开关影响）。

```toml
[runtime]
max_sessions = 128                     # 本地应用及代理会话上限（1..=1024，默认 128）
centralized_memory_bytes = 67108864    # 集中路径共享字节总预算（65536..=1073741824，默认 64 MiB）
max_session_memory_bytes = 8388608     # 单本地会话集中路径最大占用字节数（4096..=centralized_memory_bytes，默认 8 MiB）
max_session_pending_calls = 4096       # 单本地会话集中路径最大并发未完成调用数（1..=65536，默认 4096）
```

当单个会话的在途调用数达到 `max_session_pending_calls` 时，新的集中调用会返回 `ResourceExhausted`；`max_session_memory_bytes` 由该会话的在途集中调用、排队发布和保留的 Field 值共用。其他应用保持各自独立的会话额度，同时共同受全局 `centralized_memory_bytes` 约束。通过 `someipxctl config check` 可离线查看合并后的 `[runtime]` 生效值。应用断开后，若仍有未释放的发布批次或共享 Field 切片引用，对应额度会在最后一个引用释放时归还。

在多网络域共享同一分片时，各网络域受独立固定积压上限（2,048 条与 6 MiB，域队列为空时允许单条不超过 8 MiB 的大消息）以及分片总上限约束；超出上限时直接返回 `ResourceExhausted`，不跨域名借用或回收其他域的在途条目。

### 6. SDK 线程池规模：`[sdk]`

应用配置文件可在 `[sdk]` 表中调整本实例线程池规模（每项合法范围 `1..=16`），使 Rust SDK 与 C SDK 行为一致：

```toml
[sdk]
control_timeout_ms = 2000
io_workers = 1
control_workers = 1
business_workers = 1
subscription_workers = 1
```
