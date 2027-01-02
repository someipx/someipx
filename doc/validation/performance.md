# 性能、容量与持续通信验证

[English](../en/validation/performance.md) | 简体中文

本文档汇总 someipx 的本机与跨节点性能基线、容量承载、持续通信实测、已知瓶颈与复现命令。各物理节点与外部对端测量均标注实测日期与对应版本，历史调优记录见 Git 提交。

---

## 1. 本机跨进程调用基线

2026-12-20（早期版本，`v0.3.0` 基线；`v0.4.0` 已在 macOS ARM64 通过本机 `ipc-reference` 配对检查，Linux 物理节点复测待执行）在两台 Linux 节点上测量，守护进程、提供者和消费者各占一个独立进程。二进制通过 `cargo zigbuild --release --locked --features vendored-openssl`（rustc 1.99.1）交叉编译，使用 `scripts/performance.py --log-mode console-error`，每个档位跑 5 轮取中位数，延迟取最慢客户端的分位数。

表格里的两种调用方式：
- **异步等待**：调用方用 Rust `call().await` 等回复，每个客户端同时只发 1 个请求。
- **常驻回调**：每个客户端提前注册 1 个回调函数，每次调用复用它收回复（与 vSomeIP 对比时用这一种）。

两台节点合计 120 轮本机方法调用基准均走了在线直连（零集中转发、零错误、零超时）。守护进程默认 9 个线程，常驻内存 8.6～9.6 MiB；提供者 4.4～5.2 MiB。`x86_64` 节点上守护进程 CPU 为 0.00～1.00 µs/次；ARM64 节点在 64 B～64 KiB 为 0.00～0.33 µs/次，512 KiB 为 33.33 µs/次。

### 1.1 Linux `x86_64`（28 vCPU，Linux 内核 6.6.87）

注：本节使用独立的 28 vCPU Linux `x86_64` 节点，与第 2、3 节中的 6 核 `x86_64` 物理节点不同。

| 测试项 | 载荷 / 并发 | 每轮次数 | 吞吐（次/秒，CV） | P50（µs） | P95（µs） | P99（µs） | 总 CPU（µs/次） |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 异步等待 | 64 B，1 个客户端 | 100,000 | 13,340（0.51%） | 74.08 | 79.18 | 99.53 | 75.30 |
| 常驻回调 | 64 B，1 个客户端 | 100,000 | 11,720（1.12%） | 85.07 | 95.14 | 122.50 | 83.00 |
| 异步等待 | 1400 B，1 个客户端 | 100,000 | 13,281（0.99%） | 74.41 | 79.30 | 104.67 | 75.90 |
| 常驻回调 | 1400 B，1 个客户端 | 100,000 | 11,557（2.29%） | 85.48 | 92.43 | 120.41 | 84.70 |
| 异步等待 | 64 B，4 个客户端 | 50,000 | 54,175（5.79%） | 75.07 | 96.08 | 111.58 | 55.30 |
| 常驻回调 | 64 B，4 个客户端 | 50,000 | 43,285（6.02%） | 93.09 | 116.58 | 132.89 | 70.80 |
| 异步等待 | 1400 B，4 个客户端 | 50,000 | 49,467（2.59%） | 81.42 | 108.15 | 138.99 | 60.95 |
| 常驻回调 | 1400 B，4 个客户端 | 50,000 | 38,235（3.07%） | 102.40 | 140.88 | 199.14 | 80.90 |
| 异步等待 | 64 KiB，1 个客户端 | 10,000 | 10,701（1.35%） | 89.56 | 109.88 | 142.71 | 101.00 |
| 常驻回调 | 64 KiB，1 个客户端 | 10,000 | 9,573（2.15%） | 101.40 | 123.39 | 160.52 | 110.00 |
| 异步等待 | 512 KiB，1 个客户端 | 1,500 | 6,023（2.72%） | 162.08 | 187.12 | 224.23 | 240.00 |
| 常驻回调 | 512 KiB，1 个客户端 | 1,500 | 5,534（3.12%） | 171.91 | 207.28 | 247.67 | 240.00 |
| 事件分发 | 64 KiB，8 个订阅者 | 400 | 6,203（6.87%） | 156.65 | 192.21 | 228.59 | 425.00 |
| 进程内回环 | 64 B，1 个客户端 | 20,000 | 11,616（2.00%） | 85.30 | 91.87 | 118.97 | 85.00 |

### 1.2 Linux ARM64（4 核 Cortex-A72，Linux 内核 6.18.60，`ondemand`）

| 测试项 | 载荷 / 并发 | 每轮次数 | 吞吐（次/秒，CV） | P50（µs） | P95（µs） | P99（µs） | 总 CPU（µs/次） |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 异步等待 | 64 B，1 个客户端 | 30,000 | 12,825（0.62%） | 77.59 | 79.24 | 89.59 | 120.00 |
| 常驻回调 | 64 B，1 个客户端 | 30,000 | 11,929（1.57%） | 82.48 | 98.42 | 100.96 | 127.67 |
| 异步等待 | 1400 B，1 个客户端 | 30,000 | 12,283（0.74%） | 81.03 | 82.74 | 93.22 | 123.33 |
| 常驻回调 | 1400 B，1 个客户端 | 30,000 | 11,181（1.93%） | 86.87 | 104.07 | 129.55 | 133.67 |
| 异步等待 | 64 B，4 个客户端 | 15,000 | 27,759（1.38%） | 137.11 | 212.10 | 266.47 | 110.50 |
| 常驻回调 | 64 B，4 个客户端 | 15,000 | 23,407（2.06%） | 169.01 | 256.80 | 310.43 | 128.17 |
| 异步等待 | 1400 B，4 个客户端 | 15,000 | 25,861（2.21%） | 148.61 | 223.68 | 280.47 | 117.67 |
| 常驻回调 | 1400 B，4 个客户端 | 15,000 | 21,965（1.54%） | 177.79 | 268.25 | 326.32 | 137.83 |
| 异步等待 | 64 KiB，1 个客户端 | 3,000 | 4,900（2.26%） | 202.57 | 228.53 | 258.88 | 300.00 |
| 常驻回调 | 64 KiB，1 个客户端 | 3,000 | 4,675（1.84%） | 208.18 | 242.84 | 272.21 | 310.00 |
| 异步等待 | 512 KiB，1 个客户端 | 600 | 575（0.69%） | 1,738.73 | 1,800.34 | 1,846.98 | 3,066.67 |
| 常驻回调 | 512 KiB，1 个客户端 | 600 | 567（1.26%） | 1,760.91 | 1,809.58 | 1,852.50 | 3,066.67 |
| 事件分发 | 64 KiB，8 个订阅者 | 200 | 857（1.15%） | 1,156.27 | 1,286.75 | 1,371.67 | 3,400.00 |
| 进程内回环 | 64 B，1 个客户端 | 10,000 | 12,020（1.31%） | 81.09 | 90.07 | 97.01 | 126.00 |

### 1.3 Linux ARM64 本机对比 vSomeIP 3.8.0（2026-12-20，早期版本）

5 轮交替（共 30 对，全部零错误；`v0.4.0` 复测待执行）：someipx 用常驻回调 + 在线直连，vSomeIP 3.8.0 使用独立 `routingmanagerd`，回复防抖与最大保留时间设为 `0`，日志级别 `error`。每格按 `someipx / vSomeIP` 排列：

| 载荷 / 并发 | 吞吐（次/秒） | 变化 | P50（µs） | P95（µs） | P99（µs） | 总 CPU（µs/次） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 B，1 个客户端 | 11,739 / 9,678 | +21.3% | 82.83 / 99.01 | 98.98 / 117.51 | 102.22 / 123.09 | 128.5 / 161.5 |
| 64 B，4 个客户端 | 23,222 / 19,543 | +18.8% | 168.72 / 198.05 | 255.10 / 293.04 | 313.82 / 338.91 | 128.5 / 162.8 |
| 1400 B，1 个客户端 | 11,191 / 9,236 | +21.2% | 86.68 / 104.22 | 102.79 / 124.18 | 107.44 / 131.81 | 134.0 / 166.5 |
| 1400 B，4 个客户端 | 21,806 / 19,098 | +14.2% | 180.62 / 202.53 | 274.73 / 297.54 | 332.89 / 345.23 | 137.2 / 171.0 |
| 64 KiB，1 个客户端 | 4,669 / 2,651 | +76.1% | 210.01 / 373.34 | 245.55 / 431.63 | 276.99 / 474.67 | 315.0 / 510.0 |
| 512 KiB，1 个客户端 | 563 / 291 | +93.7% | 1,772.21 / 3,436.99 | 1,841.35 / 3,503.03 | 1,871.08 / 3,534.93 | 3,100.0 / 4,725.0 |

---

## 2. 跨节点网络基线
<a id="2-跨节点网络基线"></a>

### 2.1 物理有线双节点对比 vSomeIP 3.8.0（2026-12-21，早期版本）
<a id="linux-双节点与-vsomeip-对比"></a>

客户端运行在 `x86_64` 节点（有线局域网，基础往返约 1.5 ms），提供端运行在 ARM64 节点（硬件见[物理有线双节点验证](local.md#物理有线双节点验证)，默认缓冲区配置，四核锁定 `performance` 1500 MHz，避免单并发低负载下 `ondemand` 调频导致轮间频率抖动；`v0.4.0` 复测待执行）。5 轮交替对比 someipx 与原版 [vSomeIP 3.8.0](interop.md#11-构建-vsomeip-380-对端)（共 90 次测量，零错误），客户端使用 `tests/performance/rr_window.py`，双方均使用独立路由进程与回显应用进程，vSomeIP 3.8.0 关闭服务发现、回复防抖与最大保留时间设为 `0`、日志级别 `error`。提供端 CPU 取路由进程与回显应用进程各线程 `/proc/<pid>/task/<tid>/schedstat` 第一列增量之和除以含预热的总次数。

每格按 `someipx / vSomeIP` 排列。“同时 16 个请求”指客户端流水线发出 16 个请求不等前一个返回：

| 传输、载荷、并发 | 吞吐（次/秒） | 吞吐变化 | P50（µs） | 同轮 P50 差（µs） | P95（µs） | P99（µs） | 提供端 CPU（µs/次） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| UDP 64 B，1 个请求 | 626 / 639 | -2.1% | 1,537 / 1,515 | +31.8 | 1,977 / 1,933 | 2,376 / 2,348 | 205 / 142 |
| TCP 64 B，1 个请求 | 624 / 632 | -1.3% | 1,549 / 1,526 | +29.1 | 1,965 / 1,931 | 2,379 / 2,358 | 189 / 143 |
| UDP 1400 B，1 个请求 | 581 / 592 | -1.9% | 1,639 / 1,614 | +28.5 | 2,051 / 2,020 | 2,484 / 2,446 | 217 / 154 |
| TCP 1400 B，1 个请求 | 576 / 591 | -2.7% | 1,663 / 1,640 | +29.4 | 2,069 / 2,040 | 2,491 / 2,464 | 200 / 152 |
| UDP 64 B，同时 16 个请求 | 9,547 / 10,618 | -10.1% | 1,679 / 1,494 | +175.9 | 1,777 / 1,601 | 1,865 / 1,666 | 55 / 88 |
| TCP 64 B，同时 16 个请求 | 9,602 / 10,315 | -6.9% | 1,652 / 1,544 | +102.0 | 1,740 / 1,603 | 1,828 / 1,660 | 58 / 104 |
| UDP 64 KiB，1 个请求 | 276 / 256 | +7.8% | 3,613 / 3,920 | -270.5 | 3,957 / 4,195 | 4,054 / 4,273 | 1,526 / 1,903 |
| TCP 64 KiB，1 个请求 | 400 / 396 | +1.0% | 2,491 / 2,516 | -25.5 | 2,595 / 2,621 | 2,720 / 2,687 | 845 / 834 |
| TCP 64 KiB，同时 16 个请求 | 1,246 / 1,322 | -5.7% | 13,398 / 11,973 | +1,425.8 | 13,694 / 14,173 | 14,990 / 15,928 | 1,054 / 1,456 |

- **小包单并发**：64 B 与 1400 B 的同轮 P50 差值一致（+28.5～+31.8 µs）；回显应用进程 CPU 已与 vSomeIP 基本持平（70～78 µs 对 69～77 µs），差距集中在路由守护进程（119～139 µs 对 67～79 µs）。
- **并发与大包**：16 并发 64 B 下提供端总 CPU 低 37%～44%（55～58 µs 对 88～104 µs）；64 KiB UDP 单并发吞吐高 7.8%、P50 低 270.5 µs、CPU 省 20%。
- **内存占用**：两套协议栈提供端常驻内存均在 15～16 MiB。

另在反方向（ARM64 客户端 → `x86_64` 提供端，基础往返约 0.3 ms）运行 3 轮（仅 someipx，零错误）：

| 传输、载荷、并发 | 吞吐（次/秒） | P50 / P95 / P99（ms） |
| --- | ---: | ---: |
| UDP 64 B，1 个请求 | 3,061 | 0.307 / 0.381 / 0.490 |
| TCP 64 B，1 个请求 | 2,912 | 0.324 / 0.408 / 0.494 |
| UDP 64 B，同时 16 个请求 | 16,615 | 0.924 / 1.120 / 1.178 |
| TCP 64 B，同时 16 个请求 | 16,582 | 0.954 / 1.132 / 1.190 |
| UDP 1400 B，1 个请求 | 2,358 | 0.409 / 0.470 / 0.602 |
| TCP 1400 B，1 个请求 | 2,248 | 0.431 / 0.495 / 0.613 |
| UDP 64 KiB，1 个请求 | 211 | 4.675 / 4.922 / 4.993 |
| TCP 64 KiB，1 个请求 | 465 | 2.148 / 2.245 / 2.303 |
| TCP 64 KiB，同时 16 个请求 | 1,738 | 9.023 / 9.287 / 10.139 |

### 2.2 物理有线大 UDP 承载与 16 订阅端事件
<a id="物理有线链路测量"></a>
<a id="物理双节点分档结果"></a>

在上述 ARM64 与 `x86_64` 千兆有线链路上，使用 `tests/acceptance/physical.py --topic udp-load` 分档验证（早期版本实测，`v0.4.0` 复测待执行）：

- **64 KiB UDP 并发回显**：当两端接收缓冲足够容纳并发 TP 突发（例如 `net.core.rmem_max` 达到 4 MiB）且对新建 UDP 五元组做串行预热后，并发 4 / 16 / 32 均可稳定零丢包通过（有线双节点多轮复测均无丢包与超时）。部署或测试中若出现超时，主要受两类环境条件影响：一是接收端受系统默认 `net.core.rmem_max`（212 KiB）限制，套接字接收缓冲（约 425 KiB）不足以承接 16 并发约 1.1 MiB 回复分片，会触发内核 `RcvbufErrors` 丢包；二是新建 UDP 五元组未经预热时，中间转发设备从软件路径切换至硬件快速转发会导致跨会话分片交错，共用同一 Client ID 的旧会话按 `PRS_SOMEIP_00742` / `00750` 被新会话抢占（`tp_session_superseded`，此时内核 UDP 丢包计数为 0）。
- **16 订阅端 64 KiB 单播事件**：

| 负载档位 | ARM64 → `x86_64` | `x86_64` → ARM64 |
|---|---|---|
| 10 / 25 / 50 Hz（约 84 / 210 / 419 Mbit/s） | 4800/4800，零丢包 | 4800/4800，零丢包 |
| 50 Hz（16 实例真实 SDK 接收端） | 4800/4800，零内核丢包 | 4800/4800，零内核丢包 |
| 100 Hz（约 892 Mbit/s 线速，4 MiB 缓冲） | Python 接收端 4800/4800 | 16 实例 SDK 接收端 10/10 轮 4800/4800，零丢包（详见[ARM64 100 Hz 物理节点接收实测](#arm64-100hz-reception)） |
| 200 Hz 超载（约 1.68 Gbit/s） | 预期丢包，回落 10 Hz 后立即恢复 1600/1600 | 预期丢包，回落 10 Hz 后立即恢复 1600/1600 |

#### ARM64 100 Hz 物理节点接收实测（2026-12-27，早期版本）
<a id="arm64-100hz-reception"></a>

Linux `x86_64`（6 核，内核 7.2.15）通过千兆有线链路向 Linux ARM64（4 核 Cortex-A72，内核 6.18.60，`performance` 调频策略）发送 16 订阅端 64 KiB 单播事件，MTU 为 1500。守护进程均使用 Release 构建与 `--workers 2`，16 个接收套接字各请求 4 MiB，Linux 各回读 8 MiB（均未受内核上限限制）。

每次启动先以 50 Hz 预热 5 次，随后每档发布 300 次、每次向 16 个订阅端各发送 64 KiB，应交付 4,800 条（100 Hz 每轮持续 3 秒）。连续执行 1 轮 50 Hz 与 10 轮 100 Hz：

| 负载档位 | 轮次 | 累计交付 | 单轮接收跨度 | 内核丢包 / 会话队列断开 / TP 异常 | 接收端守护进程工作线程 CPU（每轮） |
|---|---:|---:|---:|---|---|
| 50 Hz | 1/1 零丢包 | 4,800/4,800 | 5.988 s | 全部为 0 | `someipx-io-0`: 2.46 s；`someipx-io-1`: 2.28 s |
| 100 Hz | 10/10 零丢包 | 48,000/48,000 | 2.993–2.999 s | `RcvbufErrors=0`、`session_queue_failure=0`、`tp_session_superseded=0`、`tp_timeouts=0` | `someipx-io-0`: 2.42–2.52 s（15 路分流 UDP/TP 接收）；`someipx-io-1`: 2.27–2.71 s（1 路本地 UDP/TP 接收、事件桥与 4 路 IPC 写） |

所有轮次均无重复与载荷错误；在 `someipx-io-1` 调度到承载网卡中断的 `cpu0` 的轮次中仍保持零丢包。

### 2.3 已连接 UDP 批量重组回放
<a id="tp-batch"></a>

在 Linux ARM64 虚拟机（4 个虚拟 CPU，内核 7.0.14，Release，早期版本）上，单线程处理 4,800 条通知，每次向解码器输入一个数据报的耗时中位数为 **25.49 ms**，每次最多输入 16 个为 **18.64 ms**，降低 26.9%。同一测试程序按 1、16、16、1 的顺序切换批宽，执行 6 轮，每种批宽各取 12 个样本。

16 个独立重组器各接收 300 条顺序到达的 64 KiB 通知，每条 48 片。每 24 片为一次突发，逐片输入或按 16 片、8 片分两批输入。计时包括解码、成员检查、重组、载荷比对和额度释放，不含套接字收发、IPC 和应用回调。独立的 Linux 回环测试将 48 片通知和一条小通知连续放入接收队列，验证实际收包及交付顺序。端到端交付率见[ARM64 100 Hz 物理节点接收实测](#arm64-100hz-reception)。

在开发机交叉编译：

```sh
cargo zigbuild --locked --release --target aarch64-unknown-linux-gnu.2.31 \
  -p someipx-daemon --features vendored-openssl --tests
```

将 `target/aarch64-unknown-linux-gnu/release/deps/` 下生成的 `someipx_daemon-<hash>` 可执行文件复制到 Linux ARM64 测试节点，命名为 `daemon-tests` 后执行：

```sh
for i in 1 2 3 4 5 6; do
  SOMEIPX_TP_EVENTS=300 ./daemon-tests tp_batch --nocapture --test-threads=1 || exit 1
done
```

---

## 3. 跨节点持续通信（Soak）
<a id="六小时物理双节点实测"></a>

2026-11-18（早期版本，`v0.4.0` 复测待执行）在上述 ARM64 与 `x86_64` 物理双节点上运行 6 小时双向混合通信负载（64 B / 64 KiB UDP 与 TCP 回显、FF、Field、UDP 单播/组播 TP 及 TCP 事件），每 5 秒注入异常报文与 TP 缺片恢复，每 240 秒交替强制终止（`SIGKILL`）与正常停止提供者，每 4 轮重启正向守护进程并保持反向守护进程常驻：

- 共完成 183,106 个混合通信循环、7,626 轮异常输入与 TP 乱序恢复、每方向 78 轮应用重启和正向 19 轮守护进程重启；正常窗口内错误、损坏、重复、乱序和事件缺口均为 0。
- 360 次每分钟采样显示常驻守护进程后半程 RSS 趋平，停止负载后应用、资源与在途调用计数全部归零，FD 回落到 16。

| 常驻守护进程 | RSS 首 / 末 / 峰（KiB） | 全程 / 末三小时斜率（KiB/小时） | FD 范围 |
| --- | ---: | ---: | ---: |
| `x86_64` 提供端 | 10,968 / 16,800 / 16,800 | 266.2 / 35.3 | 16–29 |
| ARM64 消费端 | 8,936 / 13,916 / 14,200 | 562.8 / 67.2 | 16–31 |

---

## 4. 已知瓶颈与已评估取舍

- **跨节点单并发固定开销**：64 B 与 1400 B 单并发 P50 比 vSomeIP 3.8.0 高约 29～32 µs，提供端 CPU 差距集中在路由守护进程（Tokio 异步任务调度、单分片状态锁、队列与字节上限控制及单写任务转发），回显应用进程 CPU 已基本持平。
- **同域多应用共享单分片锁**：运行时状态按网络域分片后，不同网络域之间的集中调用与协作事件发布已消除跨线程锁争用；归属同一网络域的多个本地会话默认绑定在同一工作线程与同一 `DomainShard` 内顺序执行，仅在多域应用跨工作线程访问同一网络域时才会竞争该域的分片锁。
- **跨进程 UDS 排队**：单客户端跨节点集中调用中，双端 UDS 单写任务排队合计约 22 µs；已评估在释放运行时锁后由数据通道空闲直写（带部分写入接管与顺序保证），但并发协调复杂度过高、边际收益有限，维持单一写任务。

---

## 5. 复现命令

### 本机混合负载与异常并发
<a id="网络异常输入与正常应用并发"></a>

```sh
cargo build --release --locked
python3 tests/integration/async_load.py --duration 3 --output target/mixed-load.json
python3 tests/integration/loopback_business.py --burst --duration 3
python3 tests/integration/loopback_business.py --network-check --duration 3
python3 tests/integration/full_sessions.py
```

### 本机 IPC 性能回退自动检测
<a id="ipc-regression"></a>

**同环境相对比较。** PR 任务使用同一份测试驱动，在同一 Linux 节点上测量目标分支基准提交和预合并提交。开发机复现时，在两份源码目录中分别执行 `cargo fetch --locked` 和 `python3 scripts/performance.py --build-only --output "$DIR"`，使用不同的绝对输出目录。将基准目录赋给 `BASE_DIR`，候选目录赋给 `BUILD_DIR`。两次构建应使用相同的 Rust 工具链、驱动源码和构建选项。

```sh
python3 scripts/performance.py --scenario ipc-reference \
  --build "$BASE_DIR" "$BUILD_DIR" --output target/ipc-pair.json
python3 scripts/summarize-performance.py --check relative target/ipc-pair.json \
  > target/ipc-summary.json
```

单客户端分别使用异步等待和常驻回调，采用默认工作线程数、控制台错误日志，不限发送速率。每档预热 50 次，64 B 和 1400 B 各测 30,000 次，64 KiB 测 3,000 次。默认测 5 轮，每轮交换两个构建和两种完成方式的先后顺序。

对每个档位的每项指标，先计算各轮候选相对基准的变化百分比，再取中位数。变化超过下表阈值且至少 80% 的配对轮次变差，才判定回退。这些相对阈值用于 CI，产品绝对指标单独验收。

| 指标 | 回退判定阈值 |
| --- | --- |
| 每秒调用次数 | 下降超过 10% |
| P50 / P99 | 分别增加超过 10% / 20% |
| 守护进程与应用合计 CPU 时间/次 | 增加超过 10% |
| 守护进程或提供端 RSS | 该进程增加超过 10%，且两组中位数之差超过 1024 KiB |

**本机 Q01 绝对指标。** 在开发机交叉编译 Release，将 `someipxd`、`someipxctl`、`performance` 示例程序和 `driver.sha256`（仅含 `tests/performance/driver.rs` 的十六进制 SHA-256 值）复制到参考节点的 `BUILD_DIR`，在该节点用两个 Python 脚本执行以下命令。检查要求 Linux aarch64、四核 Cortex-A72 和 `ondemand` 调频策略。内核与背景负载应和[本机基线](#1-本机跨进程调用基线)保持一致。

```sh
python3 scripts/performance.py --scenario ipc-reference \
  --build "$BUILD_DIR" --output target/ipc-arm64.json
python3 scripts/summarize-performance.py --check arm64-q01 target/ipc-arm64.json \
  > target/ipc-arm64-summary.json
```

两种完成方式分别按 [Q01 本机指标](../requirements.md)判定。P50 与吞吐取多轮中位数，提供端 RSS 检查每轮结束时的采样值。跨 ECU 吞吐和 RSS 峰值需另行测量。

退出码 0 表示通过，1 表示回退，2 表示输入无效，例如缺轮、集中回退、错误、超时、丢包或工作负载不匹配。查看 `check.failures` 定位失败项，在 `paired_ipc` 中核对各指标的变异系数和变差轮数。CI 将已生成的原始与汇总 JSON 存入 `ipc-performance` 构件。波动较大时在空闲节点复测。省略 `--check` 时只汇总数据。

### 本机方法调用、多域分片基准与 vSomeIP 配对

```sh
python3 scripts/performance.py --build-only --output "$BUILD_DIR"
python3 scripts/performance.py --scenario multi-domain-rr --workers 4 --rounds 5 \
  --log-mode console-error --build "$BASE_DIR" "$BUILD_DIR" --output target/multi-domain-rr.json
python3 scripts/performance.py --scenario multi-domain-events --workers 4 --rounds 5 \
  --log-mode console-error --build "$BASE_DIR" "$BUILD_DIR" --output target/multi-domain-events.json
python3 scripts/performance.py --scenario ipc --ipc-completion async registered \
  --payload-bytes 64 --clients 1 --rounds 5 --samples 100000 \
  --build "$BUILD_DIR" --output target/ipc.json
python3 scripts/summarize-performance.py target/ipc.json

VSOMEIP_PREFIX="$PREFIX" sh tests/performance/build.sh target/performance-tools
python3 tests/performance/paired_vsomeip_ipc.py \
  --someipx-build "$BUILD_DIR" --vsomeip-source "$VSOMEIP_SRC" \
  --router "$ROUTINGMANAGERD" --library-path "$PREFIX/lib" \
  --provider target/performance-tools/vsomeip-performance-server \
  --client target/performance-tools/vsomeip-performance-ipc-client \
  --rounds 5 --samples 20000 --clients 1 --payload-bytes 64 \
  --output target/validation/vsomeip-ipc-64
```

### 跨节点对标、容量与长时间稳定性测试

```sh
run=target/performance-$(date +%Y%m%d-%H%M%S)
python3 tests/performance/run_vm.py \
  --ssh <peer-host> --remote-source <remote-src> --remote-root <remote-perf> \
  --vsomeip-root /path/to/someipx-interop \
  --output "$run" --samples 1000 --events 200 --repeats 3 --windows 1 4 16
python3 tests/performance/run_capacity_vm.py \
  --ssh <peer-host> --remote-source <remote-src> --remote-root <remote-perf> \
  --output "${run}-sdk"
python3 tests/performance/summarize.py "$run/results.json" --output "$run/summary.json"

python3 tests/acceptance/physical.py --topic udp-load --samples 200 --events 300 --repeats 3 --overload \
  --target-100hz --sdk-consumer local --udp-receive-bytes 4194304 \
  --local-ssh <arm64-host> --local-root "$ARM64_BUILD" --local-ip <arm64-ip> --local-interface <arm64-iface> \
  --ssh <x86-host> --remote-root "$X86_BUILD" --remote-ip <x86-ip> --remote-interface <x86-iface> \
  --output target/udp-load

python3 tests/acceptance/vm_soak.py --packages --seconds 21600 --hold 240 --sample-seconds 60 \
  --local-ssh <arm64-host> --local-root "$ARM64_SDK" --local-ip <arm64-ip> --local-interface <arm64-iface> \
  --ssh <x86-host> --remote-root "$X86_SDK" --remote-ip <x86-ip> --remote-interface <x86-iface> \
  --output target/soak-six-hour
```

---

## 6. 未测范围

- 8 小时以上稳定性测试、分钟至小时级持续近千兆线速运行（[ARM64 100 Hz 接收实测](#arm64-100hz-reception)为 10 轮 3 秒窗口）、单应用进程持续运行测试，以及目标车载 ECU 与 QNX 平台上的 Q01～Q03 指标。
- `x86_64` 节点本机及 ARM64 → `x86_64` 方向与 vSomeIP 3.8.0 的对比、跨节点多域远端网络事件订阅吞吐对标（当前 `multi-domain-events` 测量本节点 4 域协作发布与集中交付），以及上述 Linux 物理节点基线在 `v0.4.0` 上的复测。
- 物理断链、持续碎片洪泛和 TLS/DTLS 并发异常流量。
