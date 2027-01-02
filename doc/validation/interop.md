# 与 vSomeIP 进行互操作测试

[English](../en/validation/interop.md) | 简体中文

本文档说明如何搭建独立的 vSomeIP 3.8.0 对端，执行双向功能互操作与强制终止（`SIGKILL`）恢复验证，并汇总当前已覆盖范围与限制。运行器通过真实网络接口让双方轮流提供服务，检查服务发现、方法调用、事件、Field、组播、TP 分片、故障重启及资源清理。

---

## 1. 构建对端与网络准备

### 1.1 构建 vSomeIP 3.8.0 对端
对端节点（示例为 `<peer-host>`）需要 Git、curl、tar、CMake、支持 C++20 的编译器和 Python 3。在仓库根目录执行：

```sh
ssh <peer-host> 'mkdir -p /path/to/someipx-interop'
scp tests/interop/build_vsomeip.sh tests/interop/vsomeip-*.patch \
  <peer-host>:/path/to/someipx-interop/
ssh <peer-host> 'sh /path/to/someipx-interop/build_vsomeip.sh /path/to/someipx-interop'
```

构建脚本会安装 [COVESA vSomeIP 3.8.0](https://github.com/COVESA/vsomeip/tree/3.8.0)、Boost 1.85.0 和 GoogleTest 1.17.0 到指定目录（无需 root 权限），并应用两项针对 vSomeIP 3.8.0 已知缺陷的修复补丁：
- `tests/interop/vsomeip-multicast-tp.patch`：修复组播 TP 接收路径误用单播端点查询实例导致合法组播分片被丢弃的问题，保留未知发送者拒绝检查。
- `tests/interop/vsomeip-subscription-counter.patch`：修复 Subscribe Counter（四位订阅区分编号）的编解码、保存与 ACK/NACK 回填。可使用独立对端脚本验证 Counter 交互：

```sh
python3 tests/interop/counter_peer.py \
  --ssh <peer-host> --remote-root /path/to/someipx-interop \
  --output target/vsomeip-counter-check
```

### 1.2 准备 SD 组播路由与宿主机环境
两端通过真实网络接口直连互通（运行器默认参数 `192.168.64.1`/`bridge100` 与 `192.168.64.2`/`enp0s1` 对应 macOS 宿主机与 Linux 虚拟机桥接环境；使用物理网卡时通过命令行参数覆盖），运行器不修改防火墙、路由，也不走 SSH 转发。

- **vSomeIP 的 Linux 组播路由**：vSomeIP 3.8.0 在 Linux 上要求存在覆盖 SD 组播地址的显式路由（someipx 自身不依赖显式组播路由，仅保留默认路由即可完成收发）：
  ```sh
  sudo ip route add 239.255.43.78/32 dev enp0s1
  ```
- **macOS 宿主机 ARP 队列提示**：macOS 默认的每邻居 ARP 等待队列上限（`net.link.ether.inet.maxhold`）为 16 包。在长时间测试中若恰好触发邻居 ARP 重新解析，一次 48 片的 64 KiB UDP TP 突发发送可能会因队列满而丢片。如出现此类情况，可临时调大等待队列并刷新邻居缓存（测试结束后恢复原值）：
  ```sh
  sudo sysctl -w net.link.ether.inet.maxhold=256
  sudo arp -d 192.168.64.2
  ```
  如需只读监控内核 ARP 丢包计数，可运行 `python3 tests/interop/neighbor.py --output target/arp-samples.jsonl --seconds 4000`。

---

## 2. 运行双向功能互操作检查

先在本地构建 release/debug 程序及 `network_acceptance` 示例，再运行 `tests/interop/run_vsomeip.py`（需要抓包权限）：

```sh
cargo build --locked -p someipx-daemon -p someipx-sdk --bins --example network_acceptance
python3 tests/interop/run_vsomeip.py \
  --ssh <peer-host> --remote-root /path/to/someipx-interop \
  --output target/vsomeip-interop
```

更换节点地址或网卡时，显式传入 `--ssh`、`--remote-root`、`--local-ip`、`--remote-ip` 与 `--local-interface`。输出目录须为新目录，内含双方配置、日志、网卡抓包（`wire.pcap`）以及总结报告 `results.json`；任一失败会生成 `failure.json` 并返回非零退出码。

### 验证内容
两个方向均执行一致的功能与抓包检查（服务 ID `0x6a61`，UDP 30571、TCP 30572、SD `239.255.43.78:30490`、组播事件 `239.255.43.79:30573`）：
- 动态 SD Find/Offer 发现与版本匹配（someipx 不配置静态远端路由）；
- UDP 与 TCP 分别执行 0、64、1400、1401、65536 字节的请求响应并逐字节校验；
- UDP 单向调用（FF）与接收计数核对；
- 订阅 UDP 单播（65536 B TP）、TCP（4096 B）与 UDP 组播（65536 B TP）事件；
- Field 初始值、Setter、Getter 与更新通知；
- 暂停提供者 7 秒等待有效期到期、验证旧 `ServiceToken` 失效并恢复通信；
- 独立抓包核对 Find/Offer、订阅/ACK/退订、StopOffer 与 TP 分片报文。

---

## 3. 运行强制终止（SIGKILL）重启与持续通信验证

使用 Release 构建运行强制终止（`SIGKILL`）注入与持续收发验证（默认每个方向持续 1 小时，含启动前 3 轮与结束后 1 轮快速恢复）：

```sh
cargo build --release --locked -p someipx-daemon -p someipx-sdk --bins --example network_acceptance
python3 tests/interop/lifecycle.py \
  --ssh <peer-host> --remote-root /path/to/someipx-interop \
  --duration 3600 --restart-rounds 3 --output target/vsomeip-stability
```

运行器会分别向 vSomeIP 进程、someipx SDK 应用与 `someipxd` 发送 `SIGKILL`，覆盖 0.3 秒（有效期内）与 8.2 秒（超过 7 秒有效期）重启，核验应用断连报错、重新接入、新令牌重建订阅及持续通信期零数据损坏与零丢包；退出后核对 `someipxd` 资源及在途调用归零。

---

## 4. 当前覆盖范围与已知限制
<a id="vsomeip-互操作"></a>

- **已验证范围（早期版本实测，`v0.4.0` 复测待执行）**：在 macOS 宿主机与 Linux 虚拟机虚拟网卡环境（应用上述两项 vSomeIP 3.8.0 补丁并调大 macOS 邻居 ARP 等待队列）下，双向功能互操作（含抓包检查）及双向各 1 小时、共 42 次强制终止（`SIGKILL`）重启持续测试均已通过；someipx 在 Linux 无显式组播路由（仅保留默认路由）下也已完成双向组播 SD 与 TP 事件验证。物理双节点与 vSomeIP 3.8.0 的性能对比见[性能验证](performance.md#linux-双节点与-vsomeip-对比)。
- **未覆盖范围**：`v0.4.0` 复测、IPv6 互操作、与第三方协议栈之间的 TLS/DTLS 加密互通、多日持续运行内存趋势，以及真实车载 ECU 硬件链路互操作验证尚未完成。
