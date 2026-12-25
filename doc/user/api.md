# 应用 API 参考（Rust 与 C）

[English](../en/user/api.md) | 简体中文

[返回用户手册](README.md) · [快速开始](quickstart.md) · [核心概念](concepts.md) · [配置参考](configuration.md)

someipx 面向应用程序提供了一致的通信入口 `Application`：
- **Rust SDK**：`someipx_sdk` crate，提供 `async/await` 异步 API 及对应的阻塞封装（`_blocking`）；
- **C / C++ SDK**：`someipx_sdk_c` 库提供符合 C99 标准的类型化头文件（`include/someipx.h`）以及零外部依赖的 C++17 RAII 头文件封装（`include/someipx.hpp`，兼容 `-fno-exceptions`）。

应用只需调用业务 API 完成服务发现、方法调用、事件发布与订阅，底层的 IPC 封包、网络协议状态机及事件循环均由 SDK 与守护进程协同管理。

---

## 核心设计概念

### 1. 服务标识（ServiceId）与发现匹配（ServiceMatch）
服务在网络中由四元组唯一定位：
- `service_id` (u16)：服务编号
- `instance_id` (u16)：实例编号
- `major` (u8)：主版本号，不兼容变更时递增
- `minor` (u32)：次版本号，向下兼容变更时递增

```rust
pub struct ServiceId {
    pub service_id: u16,
    pub instance_id: u16,
    pub major: u8,
    pub minor: u32,
}

pub struct ServiceMatch {
    pub service_id: u16,
    pub instance: Instance,        // Exact(u16) | Any
    pub major: u8,
    pub minor: MinorMatch,         // Exact(u32) | Any | AtLeast(u32)
    pub domain: Option<DomainId>,  // 指定网络域，None 表示匹配配置中的唯一绑定
}
```

发现匹配支持灵活的通配规则。提供端在广播 Offer 时携带实际的 `minor`；消费端在配置中定义最低兼容版本，网络中广播的实际 `minor` 不得小于该要求。

### 2. 错误与返回码
<a id="统一错误码"></a>
<a id="错误"></a>

在 SOME/IP 体系中，通信结果分为两层，SDK 对两者进行了严格区分：
1. **SDK 本地错误（ErrorCode）**：表示本地操作失败，例如配置错误、网络断开、资源耗尽或调用超时；
2. **业务返回码（ReturnCode）**：表示网络对端实际执行业务后的返回状态，例如成功（`Ok`）、对端未就绪（`NotReady`）或业务自定义错误。

```rust
#[non_exhaustive]
pub enum ReturnCode {
    Ok, NotOk, UnknownService, UnknownMethod, NotReady, NotReachable,
    Timeout, WrongProtocolVersion, WrongInterfaceVersion, MalformedMessage,
    WrongMessageType, E2eRepeated, E2eWrongSequence, E2e, E2eNotAvailable, E2eNoNewData,
    Reserved(u8),
}
```

响应构造支持两种类型：
- **普通响应（Response）**：使用 `MethodResponse::response(code, payload)`，即使业务处理失败（如返回 `NotOk`），也可以携带正常的响应数据；
- **错误详情（Error）**：使用 `MethodResponse::error(code, error_details)`，专门用于携带接口约定的扩展错误详情。

### 3. 读取受保护数据

读取业务字节前，先看 `e2e`。Rust 的请求、事件通知、方法回调结果、`call().await` 收到的响应以及超时错误（`Error.e2e`）都提供这个字段。未启用保护时为 `None`。启用后，`profile` 表示本次检查结果，`state` 是可选的连续接收状态。两者都独立于 SOME/IP 返回码。业务载荷不含保护头，可以直接交给原有解码器。无论是远端网络调用还是同机直连或经守护进程转发的本地调用，保护和校验都在应用侧 SDK 内完成，IPC 与本地直连通道传输的都是真实受保护载荷。

```rust
let reply = app.call(&token, method_id, payload, timeout).await?;
if let Some(check) = reply.e2e {
    if !check.profile.accepted() || check.state == Some(SmState::Invalid) {
        eprintln!("丢弃此响应：{:?}", check);
        return Ok(());
    }
}
// 此处再按 reply.return_code 和 reply.kind 解释 reply.payload。
```

`OkSomeLost` 表示当前帧通过，但中间漏收过帧。对连续性要求更高的应用可只接受 `Ok`。超时时，方法结果回调仍收到本地 `Timeout`，已配置保护的调用同时报告 `NoNewData`；取消操作不伪造一次收帧检查。SDK 不会在没有事件时自行推测事件的发布周期。

在 C99 回调中读取 `request->e2e`、`result->e2e` 或 `event->e2e`。`profile == SX_E2E_UNPROTECTED` 表示未检查，`state == SX_SM_DISABLED` 表示未提供窗口状态；不要把枚举值当作位掩码。配置方式见[配置参考](configuration.md#给成员启用端到端保护)。

### 4. 回调与线程模型
<a id="回调与线程模型"></a>

SDK 连接时默认创建 3 个线程池（共 5–7 个线程），首次订阅事件时再按需创建订阅回调池（2 个线程，合计 7–9 个线程），各逻辑通道保留独立的条数与字节上限，防止高频业务回调拖慢关键控制通知：
- **I/O 线程池（1 线程）**：运行 Tokio 单线程事件循环，驱动 IPC、本机直连与定时器；
- **业务回调池（2–4 线程，按 CPU 核数取值）**：负责派发方法请求、Field Setter 与事件通知回调；
- **控制回调池（2 线程）**：由服务发现（服务可用/不可用）、调用结果（显式注册或随调用提交的回调）和诊断告警（通信中断与数据丢失）三个逻辑通道共享；
- **订阅回调池（2 线程，首次订阅时按需创建）**：负责执行订阅状态变更回调，与服务发现、结果和业务回调分开；创建后保留至应用关闭，若创建失败会返回错误，应用可以重试。

> [!IMPORTANT] 回调规则
> 同一个回调处理函数保证按序串行执行，不同处理函数的执行可能并发。**不要在回调中同步阻塞等待另一个依赖的回调**，也不要在回调中执行长时间的复杂计算。耗时任务应移交到应用自己的工作线程池中执行。

---

## Rust API

### 完整消费端示例

先按[快速开始](quickstart.md)启动 daemon 和提供者。把下面的代码保存为自己 Rust 工程的 `src/main.rs`，依赖配置见[接入步骤](README.md#在自己的-rust-工程中接入)。启动编译后的程序时，依次传入 socket 路径和配置文件路径；省略参数时按包根目录的示例路径读取配置。

```rust
use someipx_sdk::{
    Application, Config, Instance, MethodResult, MinorMatch,
    RequestOutcome, ServiceAvailability, ServiceMatch,
};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let socket = std::env::args().nth(1).unwrap_or_else(|| "/tmp/someipxd.sock".into());
    let config = std::env::args().nth(2).unwrap_or_else(|| "examples/sdk-example.toml".into());
    let app = Application::connect_blocking(socket, "rust-doc-client", Config::from_file(config)?)?;
    let client = app.clone();
    let watch = app.watch_service(ServiceMatch {
        service_id: 0x1234,
        instance: Instance::Exact(1),
        major: 1,
        minor: MinorMatch::Any,
        domain: None,
    }, move |status| {
        if let ServiceAvailability::Available(token) = status {
            let submitted = client.call_with(&token, 1, b"hello".to_vec().into(),
                Duration::from_secs(2), 0, Some(|result: MethodResult| {
                    match result.outcome {
                        RequestOutcome::Response(response) => println!("echo: {:?}", response.payload),
                        RequestOutcome::Sent => println!("sent"),
                        RequestOutcome::Failed(error) => eprintln!("call failed: {error}"),
                    }
                }));
            if let Err(error) = submitted {
                eprintln!("submit failed: {error}");
            }
        }
    })?;
    println!("press Enter to stop");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    app.stop_watch_service(&watch)?;
    app.shutdown_blocking()?;
    Ok(())
}
```

该程序注册持续发现后立即继续运行，服务可用时才提交回显请求。回调由 SDK 线程执行，不需要应用创建 Tokio 运行时。需要 `async/await` 时可使用 `Application::connect(...).await`、`call(...).await` 与 `shutdown().await`。

调用 `shutdown_blocking()` 等待超时时，SDK 返回 `ErrorCode::Timeout`，已启动的关闭任务仍会继续。重复调用不会重新启动关闭流程。

### 提供端核心接口

#### 注册与注销方法处理函数
```rust
// 注册单个方法，或使用 Method::Any 接管全部未精确匹配的方法
app.register_request_handler(service, Method::Exact(method_id), handler)?;
app.register_request_handler(service, Method::Any, fallback_handler)?;

// 注销处理函数
app.unregister_request_handler(service, selector)?;
```

#### 延迟回复（Deferred Response）
如果方法处理涉及异步 I/O 或耗时计算，不必占用 SDK 回调线程，可以使用 `request.defer()` 将响应权转移到后台业务线程。下面的 `do_heavy_computation` 由应用实现；若使用 Tokio 任务，应先从应用运行时取得并传入 `Handle`，不要假设 SDK 回调线程已进入该运行时：

```rust
app.register_request_handler(service, Method::Exact(2), |req| {
    match req.defer() {
        Ok(mut sender) => {
            std::thread::spawn(move || {
                let result_data = do_heavy_computation(); // 应用自己的同步计算
                if let Err(error) = sender.respond_blocking(
                    MethodResponse::response(ReturnCode::Ok, result_data)
                ) {
                    eprintln!("reply failed: {error}");
                }
            });
        }
        Err(error) => eprintln!("cannot defer: {error}"),
    }
})?;
```

#### 发布事件

`app.publish_event(service, event, payload)?` 返回发布操作。提交时需要为结果预留容量，只有需要排队时才占用业务队列容量。若提交直接返回 `ResourceExhausted`，本次事件尚未投递。若已取得发布操作，等待结果时发生错误则可能已有订阅者收到事件，参见[直连发送说明](runtime.md#本机方法和事件直连)。

#### Field 注册与发布
```rust
use someipx_sdk::{FieldAccessors, Setter};

// 注册 Field，并设置初始值与 Setter 回调
app.register_field(
    service,
    FieldAccessors { getter: Some(10), setter: Some(11), notifier: Some(0x8010) },
    Some(vec![1, 2, 3].into()), // 初始值
    Some(Setter::new(|req| {
        // 返回成功后，Field 的值会被正式更新并向订阅者广播通知
        MethodResponse::response(ReturnCode::Ok, req.payload)
    })),
)?;

// 主动更新 Field 并通知订阅者
let publish = app.publish_field(service, accessors, new_value)?;
publish.await?; // 等待本地写入完成
```

### 消费端核心接口

#### 持续发现（`watch_service`）
```rust
let watch = app.watch_service(query, |status| match status {
    ServiceAvailability::Available(token) => {
        // 服务可用，拿到 ServiceToken，开始发起订阅或调用
    }
    ServiceAvailability::Unavailable(service) => {
        // 服务不可用，旧令牌自动失效
    }
    ServiceAvailability::Failed(err) => {
        // 发现任务异常
    }
})?;

// 停止监听
app.stop_watch_service(&watch)?;
```

#### 方法调用（RR 与 FF）
```rust
// 1. 请求-响应（Request-Response）
let resp: ReceivedResponse = app.call(&token, method_id, payload, Duration::from_secs(3)).await?;

// 2. 单向调用（Fire-and-Forget）
app.post(&token, ff_method_id, payload, Duration::from_secs(3)).await?;

// 3. 回调式调用（获取 RequestId，用于追踪或取消）
let req_id = app.call_with(&token, method_id, payload, timeout, context, Some(|result| {
    match result.outcome {
        RequestOutcome::Response(resp) => println!("成功: {:?}", resp.payload),
        RequestOutcome::Failed(err) => eprintln!("失败: {err}"),
        RequestOutcome::Sent => println!("FF 发送成功"),
    }
}))?;

// 取消在途请求
app.cancel(req_id)?;
```

#### 事件订阅
```rust
let sub = app.subscribe(&token, event_id,
    |notification| {
        println!("收到事件 {}: {:?}", notification.event, notification.payload.as_slice());
    },
    |status| {
        println!("订阅状态变更: {:?}", status);
    },
)?;

// 可选：等待订阅正式在网络端生效（Active）
sub.wait_active(Duration::from_secs(2)).await?;

// 退订
app.unsubscribe(&token, event_id)?;
```

#### 查询方法与已订阅事件的数据路径（`method_path` / `event_path`）
```rust
let method_status = app.method_path(&token, method_id);
let event_status = app.event_path(&token, event_id);
// route 为 Centralized、DirectOnline 或 Unavailable；
// Unavailable 时 reason 细分 InvalidMethod / InvalidEvent / NotSubscribed /
// SubscriptionInactive / ControlOffline / ControlReconciling / TokenReleased 等原因。
```

普通本机单一提供端的方法与已激活订阅事件在完成 `socketpair` 挂接后返回 `DirectOnline`；Field Notifier、协作服务与远端服务返回 `Centralized`；调用 `unsubscribe` 后本地直连事件授权立即卸下，`event_path` 返回 `Unavailable`（`UnavailableReason::NotSubscribed`）。

---

## C API

C 语言头文件位于 `include/someipx.h`。所有 C 函数均返回 `int32_t` 类型的统一状态码（成功返回 `SX_OK` / 0，失败返回负数错误码）。

### 状态码对照表

| 宏定义 | 数值 | 含义与典型场景 |
| --- | --- | --- |
| `SX_OK` | 0 | 操作成功 |
| `SX_INVALID_ARGUMENT` | -1 | 参数为空、格式非法或越界 |
| `SX_INTERNAL` | -2 | 内部异常 |
| `SX_UNSUPPORTED` | -3 | 当前平台或环境不支持该特性 |
| `SX_CALLBACK_FORBIDDEN` | -4 | 禁止在回调线程内调用可能引起死锁的阻塞操作 |
| `SX_INVALID_CONFIG` | -5 | 传入的配置文本非法或校验未通过 |
| `SX_CONFLICT` | -6 | 声明冲突（如重复注册相同方法） |
| `SX_NOT_OWNER` | -7 | 无权操作该资源或句柄不匹配 |
| `SX_STALE_HANDLE` | -8 | 句柄已失效（如服务重启或会话已更替） |
| `SX_ALREADY_RELEASED` | -9 | 资源已被释放 |
| `SX_UNAVAILABLE` | -10 | 服务尚未可用或底层网络端点未就绪 |
| `SX_TIMEOUT` | -11 | 操作超时 |
| `SX_CANCELLED` | -12 | 操作已被取消 |
| `SX_DISCONNECTED` | -13 | 与 daemon 的连接中断 |
| `SX_RESOURCE_EXHAUSTED`| -14 | 本地队列已满或资源上限耗尽 |
| `SX_INVALID_MESSAGE` | -15 | 消息格式校验不通过 |
| `SX_TRANSPORT` | -16 | 底层套接字发送或接收失败 |

### C 完整示例

将下面的代码保存为包根目录的 `my_app.c`，按[接入步骤](README.md#在-cc-工程中接入)编译。先启动快速开始中的 daemon 和提供者，再从包根目录执行 `/tmp/my-app /tmp/someipxd.sock /tmp/someipx-example.toml`。代码读取完整 TOML 文件，不使用空配置占位。

```c
#include "someipx.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void on_result(void *user, const sx_app_result *result) {
    (void)user;
    if (result->kind == SX_RESULT_RESPONSE) {
        printf("echo: %.*s\n", (int)result->len, (const char *)result->data);
    } else if (result->kind == SX_RESULT_FAILED) {
        fprintf(stderr, "call failed: %d\n", result->error);
    }
    fflush(stdout);
}

static void on_service(void *user, const sx_service_availability *status) {
    if (status->kind == SX_SERVICE_AVAILABLE) {
        const uint8_t message[] = "hello from C";
        uint64_t request = 0;
        int32_t rc = sx_app_call_with(user, status->token, 1, message,
            sizeof(message) - 1, 2000, 0, on_result, NULL, &request);
        if (rc != SX_OK) fprintf(stderr, "submit failed: %d\n", rc);
    }
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s SOCKET CONFIG\n", argv[0]);
        return 2;
    }
    FILE *file = fopen(argv[2], "rb");
    if (!file) { perror("open config"); return 1; }
    if (fseek(file, 0, SEEK_END) != 0) { fclose(file); return 1; }
    long size = ftell(file);
    if (size < 0 || fseek(file, 0, SEEK_SET) != 0) { fclose(file); return 1; }
    uint8_t *config = malloc((size_t)size + 1);
    if (!config) { fclose(file); return 1; }
    size_t read = fread(config, 1, (size_t)size, file);
    int failed = ferror(file);
    fclose(file);
    if (failed || read != (size_t)size) { free(config); return 1; }
    const uint8_t name[] = "c-doc-client";
    sx_app *app = NULL;
    int32_t rc = sx_app_connect((const uint8_t *)argv[1], strlen(argv[1]),
        name, sizeof(name) - 1, config, read, &app);
    free(config);
    if (rc != SX_OK) { fprintf(stderr, "connect failed: %d\n", rc); return 1; }
    sx_service_match query = {
        .service_id = 0x1234, .instance_id = 1, .major = 1,
        .instance_is_any = SX_INSTANCE_EXACT, .minor_match = SX_MINOR_ANY,
        .minor = 0, .domain = NULL, .domain_len = 0,
    };
    sx_watch_id watch = 0;
    rc = sx_app_watch_service(app, query, on_service, app, &watch);
    if (rc == SX_OK) {
        puts("press Enter to stop");
        getchar();
        rc = sx_app_stop_watch_service(app, watch);
    }
    int32_t closed = sx_app_deinit(app);
    if (rc != SX_OK || closed != SX_OK) {
        fprintf(stderr, "watch/close failed: %d/%d\n", rc, closed);
        return 1;
    }
    return 0;
}
```

### 生命周期与回调安全约定
<a id="生命周期与回调安全"></a>

1. **借用语义与令牌所有权**：在回调中传入的 `payload`、`context` 及 `token` 仅在当前回调函数执行期间有效。如果需要在回调外跨线程持有 `token`，必须显式调用 `sx_app_retain_service_token` 增加一份可独立释放的句柄。应用仍应保证每个自有令牌只释放一次且不与并发调用竞争；若多线程意外同时调用 `sx_app_release_service`，只有一个线程会执行释放，其余调用返回 `SX_INVALID_ARGUMENT`，正在使用该令牌的在途调用不会访问已释放内存。若向守护进程撤销授权失败，令牌会保留在应用表内以便重试释放。
2. **安全的正常关闭（`sx_app_deinit`）**：调用 `sx_app_deinit(app)` 会等待所有正在执行和尚未完成的回调结束后再释放内存，截止时间取自配置中的 `sdk.control_timeout_ms`。如果关闭期间回调线程池已经停止，后续才到达的完成通知会直接丢弃、不会在关闭后触发回调函数，也不会让 `sx_app_deinit` 无限期等待。如果因业务回调尚未返回导致超时并返回 `SX_TIMEOUT`，`app` 仍保持有效，允许解除外部阻塞后重试清理，不会造成内存访问错误。
3. **禁止递归重入（`SX_CALLBACK_FORBIDDEN`）**：在任何 SDK 回调函数的执行栈中，禁止调用诸如 `sx_app_deinit`、`sx_app_resolve_service`、`sx_app_subscribe_wait_active` 等同步等待接口，以避免线程死锁。
4. **按应用实例隔离的输入暂存上限**：调用请求、回复、延迟回复、事件发布或字段更新等 C 接口时，SDK 会先把调用方传入的字节缓冲区拷贝到内部暂存区，再返回给调用方。每个 `sx_app` 实例独立拥有 8 MiB 输入暂存上限，同一进程内的多个 `sx_app` 实例互不挤占；单个应用实例在途数据超过该上限时返回 `SX_RESOURCE_EXHAUSTED`，待数据发送完成或释放后自动归还可用空间。
5. **查询方法与已订阅事件路径（`sx_app_method_path` / `sx_app_event_path`）**：传入有效 `sx_app *`、`sx_service_token *` 与方法/事件 ID，分别通过 `sx_method_path_status` 与 `sx_event_path_status`（`sx_event_route`）读取当前路径（`SX_ROUTE_CENTRALIZED`、`SX_ROUTE_DIRECT_ONLINE` 或 `SX_ROUTE_UNAVAILABLE`）及不可用原因（包括 `SX_UNAVAILABLE_INVALID_EVENT`、`SX_UNAVAILABLE_NOT_SUBSCRIBED`、`SX_UNAVAILABLE_SUBSCRIPTION_INACTIVE` 等）；该查询无阻塞，可在回调内外安全调用。

### 嵌入式钩子接口（Rust 与 C）

上层平台（如 AUTOSAR AP `ara::exec` / `ara::log`）可在连接前注册进程级钩子：
- **线程启动钩子**：Rust 使用 `Config::with_thread_start_hook`（守护进程使用 `someipx_runtime::set_thread_start_hook`），C 使用 `sx_set_thread_start_hook(handler, user)`，在每个新建工作线程（`io`/`ctl`/`biz`/`sub`）启动时触发一次，传入角色、序号与线程名；配合 `[sdk]` 四类线程数或 `Config::with_worker_counts(io, control, business, subscription)` 可缩减至轻量档位（最小各 1 线程）。
- **统一可插拔日志接口**：默认直接输出到 `stderr`（不创建本地文件或后台日志线程，受 `SOMEIPX_LOG` 与 `SOMEIPX_LOG_RATE_LIMIT` 控制）；Rust 提供 `set_log_handler`、`clear_log_handler`、`use_rust_log_facade`、`set_log_file`、`set_log_level`、`set_log_filter` 与 `set_log_rate_limit`，C 提供 `sx_set_log_handler`（传 `NULL` 恢复默认 `stderr`）、`sx_set_log_file`、`sx_set_log_level`、`sx_set_log_filter` 与 `sx_set_log_rate_limit`。回调记录包含壁钟毫秒（`wall_unix_ms`）、节点共享单调毫秒（`mono_ms`）、进程号、线程号及脱敏截断后的消息，级别过滤在格式化前执行。
- **权限策略与嵌入式守护进程宿主**：Rust 宿主进程可通过 `someipx_daemon::DaemonBuilder`（设置套接字、配置、工作线程数、`AdminPolicy`、自定义 `Authorizer` 与就绪回调 `on_ready`）在同一进程内启动守护进程并持有 `DaemonHandle` 控制优雅停机，同时支持原生 Unix `NOTIFY_SOCKET`（`sd_notify` `READY=1` / `STOPPING=1`）通知。安装 `Authorizer` 后，`authorize` 与默认拒绝的 `authorize_direct` 均接收内核 `PeerIdentity` 执行准入校验。

## C++17 RAII 封装（`include/someipx.hpp`）

面向车规 C++17 应用提供零外部依赖的单头文件封装 `include/someipx.hpp`，直接包装 C99 ABI 且完整支持 `-fno-exceptions`（通过 `someipx::Result<T>` 返回 `int32_t` 状态码，不抛出异常）：
- **确定性资源回收**：`someipx::Application`、`ServiceToken`（支持显式 `retain()` 跨线程持有）、`WatchGuard`、`SubscriptionGuard` 与 `DeferredResponse` 均遵循仅移动（move-only）RAII 语义，析构时自动退订、停止监听、释放令牌或安全关闭会话；
- **回调安全托管**：通过堆稳定回调上下文统一管理持久与一次性 `std::function` 回调，在 `Application::deinit()` 成功排空回调池后释放未执行的一次性上下文，确保回调不访问悬空内存；
- **完整通信能力**：覆盖同步/异步 RR、FF、延迟回复、`SX_ERROR` 扩展错误、事件发布/订阅、Field 读写通知、`ServiceToken::method_path(uint16_t)` / `ServiceToken::event_path(uint16_t)` 对称路径查询及 `someipx::hooks` 日志与线程启动钩子。端到端用法见随包示例 `examples/cpp_application_probe.cpp`，编译命令见[在 C/C++ 工程中接入](README.md#在-cc-工程中接入)。

## 用同一份 `.sidl` 定义生成 Rust、C99 与 C++17 编解码器
<a id="用同一份-sidl-定义生成-rust-与-c99-编解码器"></a>
<a id="用同一份-sidl-定义生成-rustc99-与-c17-编解码器"></a>

如果提供端与消费端分别采用 Rust、C99 或 C++17，各方应共用同一份[类型定义](../../examples/idl/vehicle.sidl)，并绑定到同一套[序列化配置](../../examples/idl/profiles.toml)（极少数特殊字段或位域规则另由[例外覆盖](../../examples/idl/vehicle.override.toml)补充）。`.sidl` 描述字段顺序、类型、`optional` 与 TLV 字段编号；`profiles.toml` 描述字节序、对齐、字符串编码和长度字段宽度，与 daemon 的网络配置相互独立。生成器遵循纯数据类型序列化边界，只生成数据结构与字节流编解码函数，不生成类似 `ara::com` Proxy/Skeleton 的方法调用桩代码。

在 SDK 包根目录执行下列命令，使用随包的预编译生成器。常规项目只需传入 `--schema` 和 `--profiles`/`--profile`；如果同一 C 程序需要同时接入绑定了不同 Profile 的多份服务，可用 `--c-prefix` 为生成的 C 符号增加前缀；C++17 单头文件输出可通过 `--cpp-namespace <ns>` 指定命名空间（支持 `a::b` 嵌套命名空间或空字符串全局空间，省略时按输出文件名自动推导小写标识符，如 `vehicle.hpp` 对应 `namespace vehicle`）。

```sh
bin/someipx-gen \
  --schema examples/idl/vehicle.sidl \
  --profiles examples/idl/profiles.toml --profile config2 \
  --override examples/idl/vehicle.override.toml \
  --rust generated/vehicle.rs --c-header generated/vehicle.h --c-source generated/vehicle.c \
  --cpp-header generated/vehicle.hpp
```

按目标工程语言只保留所需输出参数即可：
- **Rust**：依赖 `someipx-wire` 并引入生成的模块；发送前调用 `status.encode()?` 得到业务载荷，收到回复后调用 `VehicleStatus::decode(&payload)?`。
- **C99**：编译并链接生成的 `.c` 并包含对应 `.h`。调用 `vehicle_status_decode` 前传入新的输出变量；成功后用 `vehicle_status_free` 释放其中的动态字符串和数组，完整收发例子见 [C 应用](../../examples/c_typed_codec_probe.c)。
- **C++17（`--cpp-header`）**：生成零外部依赖的单头文件 RAII 编解码器（仅依赖标准 C++17 头文件，完整兼容 `-std=c++17 -fno-exceptions -fno-rtti`）。字段使用 `std::vector`、`std::string`（附 UTF-8/UTF-16 转换辅助函数）、`std::optional`、`std::array` 与按序号访问的 `std::variant` 自动管理内存，无需手动调用释放函数；编码提供返回 `someipx::codec::EncodeVecResult` 的 `encode()` 与写入定长缓冲区的 `encode_into(buf, cap)`（传 `nullptr, 0` 可预估编码字节数），解码提供不抛异常的 `Type::decode(buf, len)`（返回 `someipx::codec::DecodeResult<Type>` 与 `CodecError`）。结合 `include/someipx.hpp` 的端到端跨语言通信示例见 [C++17 应用](../../examples/cpp_typed_codec_probe.cpp)。

- 标量按 Profile 的 `byte_order = "big"` 或 `"little"` 编码，默认大端。长度、TLV 标签和联合体选择值始终用网络字节序；长度统计字节数，不是元素个数。默认 `struct_length_field_bytes = 0`、`fixed_array_length_field_bytes = 0`，字符串、动态数组和联合体默认使用四字节前缀。无长度前缀的联合体只接受等长、定长的备选类型。
- 仅在少数例外需要覆写时使用 `--override`：例如通过 `min_elements`、`max_elements` 限制动态数组元素数，或在变长字符串/数组后设置 `alignment_bytes`（1、2、4、8、16 或 32）。偏移从 SOME/IP 报文起点计算，最后一个成员后不追加填充。
- 字符串默认使用 UTF-8、字节序标记（BOM）和空终止符；在 Profile 或例外覆盖中 `encoding` 也接受 `utf16be`、`utf16le`。`.sidl` 中的 `string<N>` 表示定长 `N` 字节（包括标记和终止符），编码时只保留能完整放入的字符，剩余位置补零。对端若约定无 BOM 或无终止符，可显式设置 `string_bom = false` 或 `string_null_terminated = false`（或在字段例外中覆盖）。
- 需要向后演进或支持 `optional` 字段的结构体直接在 `.sidl` 字段前写 12 位编号（`1: uint16 error_code; 2: optional string ecu_name;`），即自动按 TLV 编解码（TLV 结构体始终需要非零外层长度，若当前 Profile 的 `struct_length_field_bytes` 为 `0` 则默认使用四字节前缀）。未知字段按标签跳过，已知字段重复或缺少必填字段会返回错误。变长成员及其嵌套类型继承最外层 TLV 的长度宽度，不在各字段上单独指定。
- 位域在 `--override` 的 `[types.类型名.bitfield]` 下用 `carrier` 指定 `uint8`/`uint16`/`uint32`/`uint64`，并为每个布尔或无符号整数字段给出 `offset` 和 `width`。例如示例中的 `mode = { offset = 3, width = 3 }` 使用整数的第 3～5 位，能表示 0～7。第 0 位始终是最低有效位；字节序只影响整个整数的传输顺序。位宽无效、重叠或越过承载范围时生成失败；应用值放不下时编码失败。
