# 快速开始：运行服务提供者与消费者

[English](../en/user/quickstart.md) | 简体中文

[返回用户手册](README.md) · [核心概念](concepts.md) · [应用 API](api.md)

本例先启动消费者，再启动提供者，观察服务发现、方法调用和 Field 通知。以下所有命令都从 **SDK 解压后的包根目录**执行。守护进程和诊断工具使用 `bin/` 内的预编译程序，只有 Rust 示例需要构建。

## 1. 准备配置并编译示例

本例使用[随包配置](../../examples/sdk-example.toml)。它绑定 `127.0.0.1:30401`；macOS 的回环接口为 `lo0`，Linux 为 `lo`。下面创建一份临时配置，不修改包内示例：

```sh
python3 - <<'CONFIG'
from pathlib import Path
import sys
text = Path('examples/sdk-example.toml').read_text()
if sys.platform == 'linux':
    text = text.replace('interface = "lo0"', 'interface = "lo"')
Path('/tmp/someipx-example.toml').write_text(text)
CONFIG
bin/someipxctl config check /tmp/someipx-example.toml
(cd rust && cargo build --locked --offline -p someipx-sdk --example application_provider --example application_consumer)
```

需要 Python 3 和 Rust 工具链。构建产物位于 `rust/target/debug/examples/`。Cargo 在 `rust/` 目录中读取随包的离线依赖配置；无需编译 daemon 或 C 库。

## 2. 启动守护进程

终端一进入同一个包根目录后执行：

```sh
bin/someipxd --socket /tmp/someipxd.sock
```

保持终端运行。若 socket 已被其他实例占用，先确认正在使用它的进程，不要直接删除其 socket；也可以为本例选择另一条路径，并同步修改后续命令。

## 3. 先启动消费者

终端二从包根目录执行：

```sh
rust/target/debug/examples/application_consumer /tmp/someipxd.sock /tmp/someipx-example.toml
```

终端会显示 `consumer started; press Enter to stop`。提供者尚未启动时，会收到包含 `offline; application stays running` 的服务不可用通知。消费者已完成监听注册，不需要阻塞等待提供者变为可用。

## 4. 启动提供者并观察调用

终端三从包根目录执行：

```sh
rust/target/debug/examples/application_provider /tmp/someipxd.sock /tmp/someipx-example.toml
```

提供者显示 `business provider ready`。它提供回显方法 1、单向方法 4、事件 32769，以及 Getter 2 / Setter 3 / Notifier 32770 组成的 Field，Field 初值为 7。

消费者收到服务可用通知后，订阅 Field，并调用方法 1、4、3、2。终端会显示 `submitted request`、`request ... response`、`sent (FF)`、`subscription: State(Active)` 和 `field value:` 等消息。回显请求的字节是 `hello`；Setter 写入 42，Getter 读取当前 Field 值。提供者还会每秒把 Field 更新为 7，因此通知值可能在 42 与 7 之间变化，输出顺序也取决于并发处理顺序。

在终端三按 `Ctrl-C` 停止提供者，消费者会再次显示服务不可用。重新执行提供者命令后，消费者会取得新的服务令牌并重新订阅、发起调用；这是示例在每次服务可用通知中的应用逻辑，不是 SDK 重放旧调用。

## 5. 查看状态并停止

在另一终端的包根目录执行：

```sh
bin/someipxctl --socket /tmp/someipxd.sock status
```

快照位于 JSON 的 `Ok.Snapshot.value`，包含 `core_ready`、`applications`、`resources`、`pending_calls` 和 `diagnostics`。结束时先在消费者终端按回车，再停止提供者，最后在 daemon 终端按 `Ctrl-C`。

daemon 与应用默认将结构化单行日志输出到标准错误（`stderr`），日志格式、运行期动态调级与可选本地轮转文件配置见[运行与故障排查](runtime.md#日志与故障信息)。下一步可阅读[核心概念](concepts.md)、[应用 API](api.md)或[配置参考](configuration.md)。
