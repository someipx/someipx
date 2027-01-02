# TC8 SOME/IP Server 和 ETS 测试

[English](../en/validation/tc8.md) | 简体中文

本文档说明如何运行基于 OPEN Alliance *Automotive Ethernet ECU Test Specification Layer 3–7* v3.0 的 §5.1.5 Server（93 项）与 §5.1.6 ETS（137 项）自动化一致性测试，以及协议基线设置、DUT 控制接入与当前测试范围说明。

Server 测试位于 `tests/tc8/server/`，ETS 测试位于 `tests/tc8/ets/`，共享报文编解码位于 `tests/tc8/wire.py`。

---

## 1. 运行 §5.1.5 Server Tester

<a id="启动-515-server-tester"></a>

Server Tester 是独立的 Python 程序（需 Python 3.9+），不依赖 someipx 代码即可向任意 SOME/IP DUT 发送控制命令和 UDP/TCP/组播测试报文。

### 1.1 检查与运行通用 DUT
先复制[参数模板](../../tests/tc8/server/parameters.json)，填入实验环境、网络地址与服务序列化载荷，校验通过后再运行：

```sh
cp tests/tc8/server/parameters.json /tmp/tc8-parameters.json
python3 tests/tc8/server/tester.py check --config /tmp/tc8-parameters.json --strict
python3 tests/tc8/server/tester.py run \
  --config /tmp/tc8-parameters.json \
  --output /tmp/tc8-server-results.json
```

如需在不连接 DUT 时查看全部 93 项用例清单或执行计划，或只运行指定用例：

```sh
python3 tests/tc8/server/tester.py list
python3 tests/tc8/server/tester.py plan --output /tmp/tc8-server-plan.json
python3 tests/tc8/server/tester.py run --config /tmp/tc8-parameters.json \
  --case SOMEIPSRV_FORMAT_01 --output /tmp/tc8-format-01-results.json
```

### 1.2 跨节点测试 someipx 服务端
[运行脚本](../../tests/tc8/server/run_someipx.py) 在本机启动 `someipxd` 与 `tc8_server` 示例应用，并通过 SSH 将独立 Python Tester 部署到对端节点运行（SOME/IP 报文直接经网络接口互通，SSH 仅用于启停控制与结果收集）：

```sh
cargo build --locked -p someipx-daemon --bins
cargo build --locked -p someipx-sdk --example tc8_server

python3 tests/tc8/server/run_someipx.py \
  --tester-ssh <tester-host> \
  --server-ip <server-ip> --tester-ip <tester-ip> \
  --interface <interface> \
  --output-dir target/tc8-server-run
```

测试接口定义位于 `tests/tc8/server/someipx_service.xml`（包含两项服务、多实例、Method、Field 与周期事件）。输出目录必须尚不存在，内含 `results.json`、抓包与进程日志；可使用 `--case` 筛选单条用例。

### 1.3 协议基线与能力声明
`parameters.json` 中的 `assessment` 段用于在测试前声明 DUT 的协议版本与接收策略（不会根据运行结果自动调整）：

```json
"assessment": {
  "protocol_baseline": "R24-11",
  "find_response_mode": "half_cycle_multicast",
  "find_without_unicast_flag": "multicast_reply",
  "someip_receive_return_code": "low_6_bits"
}
```

- `protocol_baseline`：可填 `R4.1.3` 或 `R24-11`。
- `find_response_mode`：`unicast`（基础单播回复）或 `half_cycle_multicast`（someipx 默认的半周期优化）。
- `find_without_unicast_flag` 与 `someip_receive_return_code`：默认分别采用 `multicast_reply` 与 `low_6_bits`，此时 93 条 Server 用例全部适用；若在 `run_someipx.py` 上显式传入 `--find-without-unicast-flag ignore --someip-receive-return-code full_byte` 测试严格 R24-11 策略（详见[配置参考](../user/configuration.md#网络域协议互操作选项)与[标准遵循](../standards.md#网络域互操作行为)），则 `SD_BEHAVIOR_04` 与 `SOMEIPSRV_RPC_07` 会标记为 `NOT_APPLICABLE`（共 91 项适用）。

### 1.4 接入外部 DUT 控制命令
配置 `control.command` 后，Tester 在每条用例的启动/停止步骤通过标准输入向控制程序发送 JSON（含 `command`: `"start"`/`"stop"`、`service_id`、`instances`、`transport`、`shared_port_with_service_id` 等字段）；控制程序退出码为 `0` 表示成功，非零退出码并在标准错误说明失败原因。失败或中断后，Tester 会自动执行停止步骤清理 DUT 状态。

### 1.5 结果状态与 Tester 自测
报告中的用例状态含义如下：`PASS`（全部断言通过）、`FAIL`（报文、时序或禁止发包断言不符）、`ERROR`（控制或运行异常）、`BLOCKED`（缺少前提或能力）、`NOT_APPLICABLE`（声明基线/策略不适用，不计入通过数）、`NOT_RUN` / `ABORTED`。

Tester 自身的单元测试（涵盖独立构造的原始字节流、93 条路径及本机套接字收发）运行命令：

```sh
python3 -m unittest discover -s tests/tc8/server -p 'test_*.py' -v
```

### 1.6 TC8 §5.1.5 用例澄清与修正说明
<a id="server-未通过项的原因分析"></a>

基于 R24-11 规范与 TC8 原文核对，Server Tester 对以下 7 项存在规格歧义或前提遗漏的用例采用了明确修正后的检查：
- **SD_MESSAGE_07**：Offer TTL 是接收端缓存有效期而非服务端自动停止提供计时；在配置周期续告（`CYCLE-INTV < TTL`）条件下，改为检查续告准时刷新与服务持续可用。
- **SD_MESSAGE_11 与 BASIC_03**：按 `PRS_SOMEIPSD_00846` 使用实际 Subscribe 中携带的客户端接收端口验证 Field 初值，而非 Offer 中的服务端口。
- **SD_BEHAVIOR_01**：统一原页错写的微秒/毫秒单位，按 `2 * REP-BASE-INTV ± ToleranceTime` 保留严格开区间边界。
- **SD_BEHAVIOR_03**：仅在声明支持半周期组播优化（`PRS_SOMEIPSD_00423`）时适用；测试等待最近 Offer 年龄进入 `[半周期, 1 周期)` 窗口后再发送 Find，若期间收到新 Offer 则重新计时。
- **SOMEIPSRV_RPC_07 与 SD_BEHAVIOR_04**：分别对应忽略返回码高两位与回复 Unicast Flag=0 的 Find，按 DUT 声明的接收策略决定适用性。
- **SOMEIPSRV_RPC_13**：在步骤发送 Find 前先等待两项服务完成初始等待并发出启动 Offer，且仅当单条消息同时包含两项目标服务时才进行双服务合包与单端点选项断言。

---

## 2. 本机运行 §5.1.6 ETS

<a id="在本机运行-516-ets"></a>

[ETS 运行脚本](../../tests/tc8/ets/run_ets.py) 在整轮测试中启动一个常驻 `someipxd`，依次由 Rust 提供端与 C99 提供端（通过 `--provider rust` 或 `--provider c99` 单独指定）按[用例目录](../../tests/tc8/ets/ets_cases.json)顺序执行全部或选定 ETS 用例。

### 2.1 构建与运行
在仓库根目录（或解压后的原生 SDK 包目录）执行：

```sh
cargo build --offline --locked -p someipx-daemon -p someipx-sdk-c
cargo build --offline --locked -p someipx-sdk --example tc8_ets

# 运行指定用例或省略 --case 遍历完整目录
python3 tests/tc8/ets/run_ets.py --case SOMEIP_ETS_034 --case SOMEIP_ETS_149
```

ETS_034 和 ETS_149 使用普通 P04，偏移为 64 位。独立 Python 对端从实际请求、响应或通知取第 8–15 字节，与 E2E 长度、计数器、Data ID 和载荷字节一起计算 CRC-32/AUTOSAR。ETS_034 以 UDP 调用方法 11，比较完整回显、重复和跳变错误响应；另以错误 CRC、错误 Data ID 或与实际 Client ID、Session ID、Message Type、Return Code 不符的 CRC 检查拒绝行为，最后验证正常通信恢复。ETS_149 等到事件组 2 的 ACK 后，以方法 6 触发事件 0x8004，使用实际 Notification Session ID 验证完整通知。这些用例验证本机 Rust、C99 提供端与独立报文字节的一致性；真实 CP/AP 对端的互通进度见[实现进度](../progress.md)。

- **端口与多地址前提**：`ETS_041`/`ETS_050` 需要本机 UDP 源端口 `30492` 空闲；`ETS_120` 与 `ETS_162` 需要第二个本机 IPv4 地址，可通过环境变量 `SOMEIPX_ETS_ALTERNATE_IP=<备用地址>` 传入（未设置时这两项跳过不运行）。
- **报告说明**：结果默认输出至 `target/validation/` 下的新建目录（或通过 `--output-dir` 指定）。`summary.json` 汇总总体状态，各用例报告包含原始收发十六进制字节与判定结果：
  - `PASS`：按 TC8 原预期通过；
  - `PASS_WITH_CORRECTION`：按修正后的前置步骤通过（如补齐显式订阅动作）；
  - `DIFFERS_FROM_TC8`：因 TC8 原文与 R24-11 冲突或产品默认行为差异导致的不同结果（逐项依据见[标准遵循](../standards.md#5-tc8-默认测试接口与规格差异说明)）。

### 2.2 单独复测 SD Session ID 回绕

```sh
python3 tests/tc8/ets/run_ets.py --case SOMEIP_ETS_152
```

测试保留 ETS 部署的 400 ms 周期。测试端先等待组播 Offer，确认服务与端口已就绪，再从本轮尚未使用的 UDP 端点发 Find。按 [AUTOSAR R24-11 SOME/IP-SD](https://www.autosar.org/fileadmin/standards/R24-11/FO/AUTOSAR_FO_PRS_SOMEIPServiceDiscoveryProtocol.pdf) 的 00255、00256 和 00631 条，组播公告和发给该对端的单播回复各自维护 Session ID 和 Reboot 标志，因此公告不计入回复数。测试端先查询一个未部署的服务，使后续 Find 和 Offer 的编号错开，能识别被测端错误照抄请求编号的情况。

每次只发一个匹配服务的 Find，收到并检查 Offer 后才发下一个。测试逐包核对服务、端点、Session ID 和 Reboot 标志：前 65,535 个单播 Offer 从 1 连续递增到 0xFFFF，标志一直为 1；后两个为 0x0001、0x0002，标志均为 0。Rust 与 C99 提供端均已通过该回绕检查。

---

## 3. 当前验证状态与限制
<a id="tc8-someip-server-tester"></a>

- **§5.1.6 ETS 本机默认子集（135 项，`v0.4.0`）**：`scripts/test.sh` 在未配置 `SOMEIPX_ETS_ALTERNATE_IP` 时跳过 `ETS_120` 与 `ETS_162`，由 Rust 与 C99 提供端执行其余 135 项；`v0.4.0` 已在 macOS ARM64 本机回归中通过。
- **§5.1.6 ETS 全量（137 项，早期版本；`v0.4.0` 复测待执行）**：配置第二个本机 IPv4 地址后，Rust 与 C99 提供端各执行全部 137 项：115 项按原预期通过（含 `ETS_152`），11 项按修正步骤通过，11 项与 TC8 原文预期不同，无跳过或执行失败。
- **§5.1.5 Server（93 项，早期版本；`v0.4.0` 复测待执行）**：在跨虚拟机默认接收策略下，全部 93 项修正后的检查均已通过；显式切换为严格 R24-11 接收策略时，91 项适用用例全部通过（`SD_BEHAVIOR_04` 与 `SOMEIPSRV_RPC_07` 为 `NOT_APPLICABLE`）。
- **适用边界**：上述结果覆盖本机与虚拟网络接口，尚未在目标车载 ECU 上完成 Server/ETS 验收，也尚未与商用 CP/AP 对端完成 E2E 互操作验证。
