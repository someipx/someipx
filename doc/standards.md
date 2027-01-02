# SOME/IP 标准遵循与追溯

[English](en/standards.md) | 简体中文

本文档说明 someipx 依据哪些 SOME/IP 规范基线、源码中如何引用规范条款、各项协议主题的遵循范围，以及产品既定的偏差与 TC8 互操作差异。
<!-- repository-only:start -->
产品具体的功能需求定义请参阅 [requirements.md](requirements.md)，各特性的实现进度请参阅 [progress.md](progress.md)。
<!-- repository-only:end -->

---

## 规范基线

someipx 以 AUTOSAR Foundation R24-11 发布的核心协议规范为基线：

- **[SOME/IP Protocol Specification](https://www.autosar.org/fileadmin/standards/R24-11/FO/AUTOSAR_FO_PRS_SOMEIPProtocol.pdf)**：报文格式、Method 调用、Event 发布订阅、Field 读写通知以及 SOME/IP-TP 传输分片与重组。
- **[SOME/IP Service Discovery Protocol Specification](https://www.autosar.org/fileadmin/standards/R24-11/FO/AUTOSAR_FO_PRS_SOMEIPServiceDiscoveryProtocol.pdf)**：服务发现（SOME/IP-SD）、Offer/Find 通告与查找、订阅协商、ACK/NACK 确认、端点选项等。
- **[E2E Protocol Specification](https://www.autosar.org/fileadmin/standards/R24-11/FO/AUTOSAR_FO_PRS_E2EProtocol.pdf)**：保护头、计数器、CRC 及接收状态机。

下文区分遵循标准的行为与产品既定的偏差；例如，默认的 Find 回复策略与 R24-11 的严格接收规则不同。

> [!NOTE] 安全传输规范归属
> 基于 TCP 的 TLS 与基于 UDP 的 DTLS 安全通信属于扩展传输安全能力，不在上述 AUTOSAR 规范正文范围内，其系统级设计详见 [design.md](design.md)。

---

## 条款编号与源码注释约定

AUTOSAR 规范中的每一条强制或建议要求均有唯一编号：
- SOME/IP 协议条款形如 `PRS_SOMEIP_00746`；
- 服务发现条款形如 `PRS_SOMEIPSD_00464`；
- 端到端保护条款形如 `PRS_E2E_00920`（用例与映射条款形如 `PRS_E2E_UC_00238`、`PRS_E2E_USE_00741`）。

涉及标准协议行为的源码注释会标明对应条款编号及其要求的核心行为：

```rust
// PRS_SOMEIP_00746: 完成重组后清除 TP 标志位并重新计算 Length。
```

- **区间引用**：若一段逻辑连续覆盖相邻条款，采用区间表示（如 `PRS_SOMEIPSD_00126..00129`）；
- **已知偏差**：对于有意偏离标准条款的设计取舍，注释中注明偏离原因并指向本文档（如 `// PRS_SOMEIP_00749: 有意偏离，详见 doc/standards.md。`）；
- **以官方规范为准**：条款措辞以 AUTOSAR 官方 PDF 为准；本文档记录主题索引、遵循范围与既定偏差。

---

## 条款与实现的对照总览

下表按协议主题归纳规范章节、核心代码位置以及协议遵循范围（`crates/wire`、`crates/protocol`、`crates/codegen` 与 `crates/sdk-rs` 随 SDK 交付包提供；`crates/daemon`、`crates/transport` 与 `crates/platform` 路径对应源码工作区内的守护进程内部模块）：

| 协议主题 | 规范章节索引 | 核心代码实现 | 遵循范围与偏差说明 |
| --- | --- | --- | --- |
| 报文头、消息类型与返回码 | FO §4.1.2–§4.1.3 | `crates/wire/src/lib.rs`、`crates/wire/src/protocol.rs` | 覆盖 16 字节报文头、协议/接口版本、`RESPONSE`/`ERROR` 与返回码组合校验及内部保留码拦截；返回码接收模式默认采用互操作配置（见[已知偏差](#已知偏差)） |
| 数据类型与序列化 | FO §4.1.4–§4.1.5 | `crates/wire/src/codec.rs`、`crates/codegen/src/` | 覆盖整数位域承载（00300）、网络序长度与标签（00759）、普通与带标签联合体长度（00126、00229）、动态数组与 TLV 跳字段（00114、00205、00217）、TLV 长度宽度继承（00241–00244）及报文偏移对齐（00569、00611）；超长动态数组严格拒绝（见[已知偏差](#已知偏差)） |
| UDP 承载与多消息处理 | FO §4.2.1–§4.2.1.1 | `crates/transport/src/datagram/mod.rs`、`crates/wire/src/lib.rs` | 覆盖单数据报多 SOME/IP 报文解析、报文级错误处理及同数据报后续合法消息继续处理 |
| TCP 承载与流解码 | FO §4.2.1.2 | `crates/wire/src/lib.rs`、`crates/platform/src/lib.rs`、`crates/daemon/src/async_gateway/mod.rs`、`crates/daemon/src/outbound/mod.rs` | 覆盖基于 Length 的 TCP 字节流成帧与跨包重组、同流错误恢复、客户端连接复用及断连重连恢复 |
| TP 分片与重组 | FO §4.2.1.4 | `crates/wire/src/tp.rs`、`crates/daemon/src/outbound/mod.rs`、`crates/daemon/src/async_gateway/mod.rs` | 覆盖分片对齐、头标志位清除与长度重算、Session 替换及可选域/服务/成员级片间间隔 `tp_separation_time_us`（`PRS_SOMEIP_00731`）；容忍有界乱序分片（见[已知偏差](#已知偏差)） |
| Method 调用与延迟响应 | FO §4.2.2–§4.2.3 | `crates/protocol/src/call/mod.rs`、`crates/protocol/src/outbound.rs`、`crates/daemon/src/execution.rs`、`crates/daemon/src/outbound/mod.rs` | 区分 RR 与 FF 语义，支持异步延迟回复、Session ID 回绕纪元轮转（`PRS_SOMEIP_00521`）、迟到响应隔离与过载保护 |
| Event、Notification 与 Field | FO §4.2.4–§4.2.5 | `crates/protocol/src/subscription/mod.rs`、`crates/protocol/src/field.rs`、`crates/protocol/src/service/mod.rs`、`crates/daemon/src/event_bridge/mod.rs` | 覆盖共享订阅合并、事件组成员约束、协作提供中断保护与 Field 初始值补发同步 |
| 报文错误与异常输入 | FO §4.2.6、§6.2 | `crates/wire/src/lib.rs`、`crates/daemon/src/async_gateway/mod.rs` | 覆盖非法 Getter 载荷拦截、服务未就绪返回 `E_NOT_READY` 及畸形帧与越界长度拒绝 |
| SD 报文、Entry 与 Options 格式 | SD §5.1.2.2–§5.1.2.4 | `crates/wire/src/sd.rs`、`crates/protocol/src/sd/mod.rs`、`crates/protocol/src/sd/options.rs`、`crates/transport/src/discovery/mod.rs` | 覆盖 SD 报文头、Flags、Entry/Option 数组边界及 IPv4/IPv6 Endpoint/Multicast 选项格式；按 Discardable 规则忽略 Load Balancing Option（见[已知偏差](#已知偏差)） |
| SD Offer、Find 与 Subscribe 条目 | SD §5.1.2.5 | `crates/protocol/src/sd/mod.rs`、`crates/protocol/src/sd/timing.rs`、`crates/transport/src/discovery/mod.rs` | 覆盖 Offer/StopOffer、Find、Subscribe/StopSubscribe 及 ACK/NACK 条目语义、Initial Wait、Repetition、Main Phase 与静默主阶段时序 |
| SD 消息处理与 ACK/NACK | SD §5.1.4.6 | `crates/protocol/src/sd/mod.rs`、`crates/protocol/src/sd/options.rs`、`crates/transport/src/discovery/mod.rs`、`crates/daemon/src/discovery/mod.rs` | 覆盖对端重启检测、条目与选项引用校验及 ACK/NACK 应答；单域超对端接纳上限时对新对端保护性静默，且 `Find` 的 `Unicast Flag = 0` 默认采用互操作回复策略（见[已知偏差](#已知偏差)） |
| SD 订阅、初值与 TTL 生命周期 | SD §5.1.6 | `crates/protocol/src/sd/mod.rs`、`crates/protocol/src/subscription/mod.rs`、`crates/transport/src/discovery/mod.rs`、`crates/daemon/src/event_bridge/mod.rs` | 覆盖订阅 TTL 续订与过期、预确认样本隔离、连续退订重订回复顺序及初值发送义务；超对端接纳上限时受容量边界约束（见[已知偏差](#已知偏差)） |
| E2E 保护（12 种 Profile 与状态机） | E2E §6.7–§6.20 | `crates/wire/src/e2e/`、`crates/sdk-rs/src/e2e/mod.rs` | 覆盖 8 种普通 Profile（P04/P05/P06/P07/P08/P11/P22/P44）与 4 种方法 Profile（P04m/P07m/P08m/P44m）、SOME/IP 保护范围映射及连续接收状态机（见[第 4 节](#4-e2e-保护范围)） |

---

## 核心协议特性详述

### 1. 客户端物理连接复用与生命周期
- **共享关联（PRS_SOMEIP_00707、00943）**：同一服务实例的方法调用、事件接收与通知必须共享同一条物理 TCP 连接或 UDP 单播关联。someipx 在客户端实现了统一的连接管理器与单路解码器，即使同一端点上运行多个服务，也能精确按服务分发数据。
- **生命周期独立性（FO §4.2.1.2）**：只有当最后一个本地使用者退出后，客户端才会主动关闭物理 TCP 连接。服务端停止提供服务（StopOffer）并不代表服务端会强行切断客户端仍持有的 TCP 连接，客户端仍可复用该连接发起后续查询。

### 2. 服务发现时序与组播规范
- **组播目标与端口绑定（PRS_SOMEIPSD_00500、00501、00600、00601）**：周期性 Offer 与主动 Find 严格使用 SD 组播目标地址，默认以该域的 `SD_PORT` 同时作为本地端口和目的端口。显式指定不同本地端口供非对称测试使用；该模式偏离标准的同端口部署，因此配置生效和离线检查时都会提示。
- **时序、静默主阶段与半周期优化（PRS_SOMEIPSD_00356、00404–00413、00421–00423、00434）**：节点在 Initial Wait 阶段随机取样并忽略收到的 Find。进入主阶段（Main Phase）后，若 `cyclic_offer_ms > 0`，收到 Find 时距离上一次广播不足半个周期采用单播回复，达到或超过半个周期则通过组播回复并重置周期定时器；若配置 `cyclic_offer_ms = 0`，完成 Initial Wait 与 Repetition Phase 后不再发送周期组播 Offer（在启用 SD 的域中强制要求 `ttl_seconds = 0xFFFFFF`），且关闭半周期组播优化，仅按标准被动单播回复携带 `Unicast Flag = 1` 的合法 Find。
- **对端重启识别（PRS_SOMEIPSD_00430、00435、00449）**：系统通过跟踪 Session ID 与 Reboot 标志位的变化识别对端重启。对端重启或收到 StopOffer 时，客户端会立即停止主动 Find 并清理旧路由，等待后续 Offer 到来后重新建立状态。
- **Offer 续订与退订交错处理（PRS_SOMEIPSD_00449、00462、00463、00577）**：客户端收到 Offer 时按规范续订，缺少确认时按适用条件发送 StopSubscribe/Subscribe 恢复；服务端在处理后续单播退订前先尝试发送已排队的确认，避免批量收包产生无谓 NACK，同时通过注册编号校验防止受阻或已失效的旧注册污染新订阅。

### 3. 应用回复类型与 Field 初始值机制
- **区分普通响应与扩展错误（PRS_SOMEIP_00901、00902、00903）**：在 AUTOSAR 规范中，非零返回码的操作依然可以使用 `RESPONSE` 报文类型携带正常的响应载荷；而 `ERROR` 类型则专门用于携带约定的扩展错误详情。Rust 和 C SDK 在 API 层面对两者做了显式类型区分，读取侧完整保留原始类型。
- **事件组成员（PRS_SOMEIP_00365）**：每个事件组至少包含一个事件或 Field。配置中 Field 通过其通知事件归组，提供端与消费端都不能用静态组播端点代替组成员。
- **Field 初始值同步（PRS_SOMEIP_00909）**：当网络订阅生效（收到 ACK）后，服务端必须向新订阅者发送 Field 的当前初始值。如果服务在多应用协作提供期间发生部分能力暂时缺失，恢复就绪后，系统会自动为当前订阅者补发一次最新的 Field 初始值。

---

### 4. E2E 保护范围

R24-11 E2E §6.7–6.14、§6.16–6.19 定义了 someipx 实现的 P04、P05、P06、P07、P08、P11、P22、P44 和四个方法 Profile（P04m、P07m、P08m、P44m）。P44 与 P04 的头布局相同，但 P44 可保护超过 4 KiB 的数据。P44m 的配置表允许上限 65536 字节，而其线上长度只有 16 位；实现拒绝不能表示的 65536 字节。方法头只用请求和响应两种类型，错误响应另用 Message Result 标识；通知使用普通 Profile。P11 采用相邻的 CRC 与计数器字节，支持 00583 定义的两种 Data ID 模式。

**SOME/IP 上的保护范围。** PRS_SOMEIP_00941 和 PRS_E2E_UC_00238 规定了保护头的位置与默认偏移。普通 Profile 从 Request ID 开始保护到报文末尾，即 `message[8..]`：Client ID、Session ID、Protocol Version、Interface Version、Message Type、Return Code 和整个载荷都参与保护，CRC 字段自身按各 Profile 的规则排除。默认偏移 64 位，保护头紧跟 Return Code。PRS_E2E_UC_00239 明列的 Profile 中，someipx 实现 P04、P05、P06、P07、P11、P22；P08、P44 也使用相同的 SOME/IP 映射。PRS_E2E_USE_00741 则明确规定四个方法专用 Profile 只保护载荷；它们以载荷起点为偏移零点，默认偏移为 0。

对方法使用普通 Profile 时，服务端用收到并验证的请求计数器保护正常或错误响应。§9.2 的标准配置在服务端取计数器最大值作为跳变阈值，客户端取 1。客户端发送普通 Profile E2E 请求时，守护进程按 `(service_id, method_id, client_id)` 跟踪当前传输纪元内已发送的最大 Session ID；按 `PRS_SOMEIP_00521` / `PRS_SOMEIP_00932`，在 `65535 -> 1` 回绕时等待在途请求结束后轮转 UDP 临时端口或 TCP/TLS/DTLS 连接（并对旧 UDP 套接字执行隔离期保留），避免迟到响应错配新请求。

E2E §6.20 的单帧映射按 00920 将 OK 和 OKSomeLost 一起计入成功数；重复、跳变和无数据不是 CRC 错误。状态机分别按 Init、Valid、Invalid 的窗口计算，扩展迁移及 NoData/Init 共用计数见 01437。

### 5. TC8 默认测试接口与规格差异说明

OPEN Alliance *Automotive Ethernet ECU Test Specification Layer 3–7* v3.0（§5.1.4 定义 ETS 接口，§5.1.5 定义 Server 用例，§5.1.6 定义 ETS 用例）部分条款引用了较早基线或存在用例内部矛盾。运行 TC8 测试套件时，以下 ETS 用例与原文步骤或预期存在明确差异（表中“协议”指 R24-11 `PRS_SOMEIP_`，SD 指 `PRS_SOMEIPSD_`）：

| ETS 用例（页） | 规格依据或用例矛盾 | someipx 的行为与测试处理 |
| --- | --- | --- |
| 003（565） | 步骤指定标量 `echoUINT8`，但通过条件要求按数组长度截短（对应动态数组条款 00375、00107、00377） | 测试改用数组方法验证：声明 2、实带 `abc` 时回 `ab`，声明超过可用字节仍报错 |
| 008（567） | 步骤与通过条件要求参数同序，但 §5.1.4.4 接口定义表要求逆序输出 | 保留接口定义：九个值按输出表逆序编码 |
| 044（578） | 概述要求去掉终止符后的孤立字节（协议 00085、00086、00092） | 编解码器按协议忽略孤立末字节（声明长度 7 的奇数字符串回复重编码为 6）；完整终止符仍不可缺少 |
| 047（580） | 用例要求忽略多出的一字节，但未明确定长上限检查与截短的先后（协议 00086、00911、00912）；ETS_063 要求拒绝超 64 字节定长串 | 先按收到的字段长度检查 64 字节上限：65 字节超长输入报错；有效短串忽略孤立末字节并补齐至 64 字节回复 |
| 059（587） | 通过条件要求错误版本单向调用不回复（协议 00189），但后续步骤要求 `resetInterface` 后仍保留写入值，与接口定义及 ETS_146 冲突 | 错误版本单向调用无回复且 Field 不变；有效重置后读回初值 `07` |
| 064（590） | TC8 要求短于 64 字节的 UTF-16 定长串均报错；协议 00373、00912、00913 允许正确终止的短串 | 收到 62 字节且正确终止的 UTF-16BE 串，接受并按 64 字节回复 |
| 066（591） | TC8 要求短 UTF-8 定长串均报错；协议 00373、00912、00913 同样适用 | 收到 63 字节且正确终止的 UTF-8 串，接受并按 64 字节回复 |
| 067（591） | 通过条件要求空动态数组完全无载荷；协议 00375、00107、00377 要求保留长度字段 | 默认使用四字节长度前缀，空数组回复为 `00 00 00 00` |
| 114（626） | 发送两条订阅却只声明一条的长度（SD 00264、00265、00130、00234）；条目数组未越出报文（00803） | 仅对声明范围内的第一条订阅回 NACK，不读取数组外字节 |
| 123（632） | TC8 要求 NACK；SD 00803 明确规定条目数组越出报文时整包丢弃 | 声明长度越出报文，整包丢弃、无回复 |
| 124（633） | 概述声称条目数组不越界，但步骤构造了超出报文的数组长度并期望 NACK | 触发 SD 00803，整包丢弃、无回复 |
| 125（633） | 报文条目数组长度为 0（SD 00265、00270、00394 要求 NACK 携带被拒订阅标识） | 条目数组长度为 0、无法识别任何订阅时不猜造 NACK，静默丢弃 |
| 130（636） | ETS 与 §5.1.5 要求对 Unicast Flag=0 的组播 Find 回复；R24-11 SD 00843 要求忽略 | 默认采用产品互操作策略组播回复；仅当域配置显式设为 `ignore` 时符合 SD 00843 |
| 135（638）、153 | 原文允许 NACK 或不回复 | 边界检查可在声明范围内识别订阅并回 NACK；测试明确要求实际收到 NACK |
| 139（642） | 选项数组声明过短导致订阅引用的选项不可读（SD 00265、00130、00234、00566） | 识别完整订阅条目，但因声明范围内读不到所需选项而回复 NACK |
| 176（663） | 连续两次订阅均带额外尾随字节且要求均回 ACK（SD 00153、00265、00273） | 两次均只解析完整选项并返回 ACK |
| 178（664） | 概述说明错误 Message ID 不解释为 SD，步骤却要求 SD NACK（SD 00151、00152、00188、00393） | 输入 `ffff:8101` 不进入 SD 处理流程，无回复 |

此外，ETS 测试脚本还对少数原文遗漏前置动作的用例补充了标准步骤（如 ETS_001/002 改用数组方法以测长度字段；ETS_081/082/103/104/105/155 在激活客户端后显式发起订阅；ETS_120/162/163 校正确认地址与回环不允许地址）。
<!-- repository-only:start -->
具体运行方法见 [TC8 测试文档](validation/tc8.md#在本机运行-516-ets)。
<!-- repository-only:end -->

---

## 已知偏差与架构取舍

<a id="已知偏差"></a>

系统在实现过程中，基于车载环境的健壮性与内存安全性考量，对部分规范细节作出了明确取舍：

### 1. SOME/IP-TP 允许有界乱序重组（PRS_SOMEIP_00749 偏离）
- **规范要求**：AUTOSAR 规范建议在接收分片时，一旦出现分片缺失或乱序，应直接取消该消息的重组。
- **someipx 实现**：在实际车载以太网复杂交换网络中，偶发的微小乱序（例如末片先到或相邻片轻度倒序）十分常见。someipx 重组器在设定的超时窗口（`tp_reassembly_timeout_ms`）内允许片段乱序到达与缺口补齐，并在完整拼装后才交付给上层，降低了偶发抖动导致的整包丢弃率。

### 2. SD 对端接纳上限与保护性静默（PRS_SOMEIPSD_00126 等偏离）
- **规范要求**：规范期望服务端对所有发来的合法订阅均应回复 ACK 或 NACK。
- **someipx 实现**：为防止网络风暴或异常节点耗尽内存，守护进程对单个网络域维护的 SD 逻辑对端数量设立了固定上限（默认 1024 个）。在容量上限内，所有订阅均正常回复 ACK 或 NACK；超出上限后，守护进程对新未知对端实施保护性静默（不分配新状态、不回复 NACK），并递增 `peer_capacity_drops` 计数，保证已接纳对端通信不受冲击。

### 3. 不实现自动负载均衡选择（PRS_SOMEIPSD_00711–00713）
- **规范内容**：Load Balancing Option 允许客户端根据服务端广播的负载权重动态选择最优实例。
- **someipx 实现**：车载通信拓扑由部署配置显式指定，系统不实现基于权重的动态实例选举逻辑。收到 Load Balancing Option 时，按规范中的 Discardable 规则安全忽略。

### 4. 网络域协议互操作默认行为
<a id="网络域互操作行为"></a>

为兼顾 R24-11 与 TC8 互操作检查，[网络域协议配置](user/configuration.md#网络域协议互操作选项)提供两项开关（默认采用兼容互操作的配置）：
- `find_without_unicast_flag`：默认 `"multicast_reply"`（向 Unicast Flag 为 0 的有效 Find 组播回复 Offer）；设为 `"ignore"` 时严格遵循 R24-11 `PRS_SOMEIPSD_00843` 忽略该条目。
- `someip_receive_return_code`：默认 `"low_6_bits"`（按低 6 位解析非 SD 报文返回码）；设为 `"full_byte"` 时严格遵循 R24-11 `PRS_SOMEIP_00187` 校验完整 8 位字节。

### 5. 应用载荷的严格解码选项
字符串默认使用 BOM 和终止符，UTF-16 的接收长度和定长上限处理见上文 ETS_044、047；仅当两端显式约定无 BOM、无终止符时才关闭对应检查。动态数组超过配置的元素上限时整段拒绝，不采用 `PRS_SOMEIP_00919` 仅保留前面元素的截断做法，通信双方应约定一致的上限策略。
