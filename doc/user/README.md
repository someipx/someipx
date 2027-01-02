# someipx SDK 用户手册

[English](../en/user/README.md) | 简体中文

欢迎阅读 someipx 用户手册。someipx 是用 Rust 实现的车载以太网 SOME/IP 通信 SDK，面向应用开发者提供符合 AUTOSAR 规范的面向服务通信能力。

整个 SDK 由三部分组成：
- **`someipxd` 守护进程**：后台常驻进程，负责网络收发、服务发现（SOME/IP-SD）、连接多路复用、TP 传输分片重组与 TLS/DTLS 安全通道；
- **应用库（SDK）**：提供 Rust 异步库（`someipx_sdk`）、C99 库（`someipx_sdk_c`，头文件 `include/someipx.h`）以及零外部依赖的 C++17 RAII 头文件封装（`include/someipx.hpp`）；
- **`someipxctl` 命令行工具**：离线检查配置、查看守护进程运行状态、导出内存协议事件回放和采样请求耗时，也可在通过进程 UID 校验后重载证书、调整日志级别或暂停/恢复指定网络域的通信。

应用代码只需要关注提供哪些服务、注册哪些处理函数以及订阅哪些事件，报文编解码、事件循环和状态机由 SDK 与守护进程处理。

---

## 导航与按需阅读

根据你的当前任务，推荐按以下路径阅读：

| 你的目标 | 推荐阅读入口 | 核心内容 |
| --- | --- | --- |
| **初次接触，体验端到端通信** | [快速开始](quickstart.md) | 在本地启动 daemon、提供者与消费者，观察自动发现与方法调用 |
| **理解车载通信模型** | [核心概念](concepts.md) | 了解守护进程架构、服务/实例、RR 与 FF、Field 缓存与就绪机制 |
| **编写应用程序** | [应用 API 参考](api.md) | 提供可编译的 Rust/C/C++17 示例，说明应用 API 与回调约定 |
| **编写部署与网络拓扑配置** | [配置参考指南](configuration.md) | 本节点与跨 ECU 配置模板，以及完整的 TOML 字段说明 |
| **启动守护进程与排查故障** | [运行与故障排查](runtime.md) | 启动参数、本机直连、容量上限、常见症状排查与日志调用追踪方法 |
| **使用命令行工具采样诊断** | [someipxctl 命令行](cli.md) | 状态快照提取与基于 `trace` 命令的分段耗时微秒级采样分析 |

---

## 构建与安装
<a id="构建与安装"></a>

拿到 SDK 交付包后，从**解压后的包根目录**执行安装和接入步骤。先查看 `bin/`、`include/`、`lib/` 和 `rust/` 是否存在；这里不是完整源码仓库，不包含守护进程与 C 库的构建工程。需要修改这些组件时，应使用完整源码仓库及其 README。

### 包内目录与运行前提

- `bin/` 提供本平台预编译的 `someipxd`、`someipxctl`、`someipx-gen` 和 ETS 测试程序。
- `include/someipx.h` 是 C99 接口，`include/someipx.hpp` 是零外部依赖的 C++17 RAII 头文件封装（兼容 `-fno-exceptions`）；`lib/` 包含 C 动态库和静态库。
- `rust/` 是 Rust SDK 与代码生成器的工作区，包含 `Cargo.toml`、`Cargo.lock`、`crates/`、`vendor/` 和 `.cargo/config.toml`。
- `examples/` 提供配置、C/C++17 示例及 `.sidl` 类型定义；`tests/` 提供随包的 TC8 和互操作测试源文件。
- `doc/user/`（中文）与 `doc/en/user/`（英文）是用户手册；`doc/design.md`、`doc/standards.md`（英文版位于 `doc/en/design.md`、`doc/en/standards.md`）说明系统架构与 AUTOSAR 规范遵循情况。

正式包面向 Linux x86-64、Linux ARM64 和 macOS ARM64。请按操作系统和 CPU 架构选择对应的包。使用系统 OpenSSL 构建时，目标系统须提供守护进程实际链接的 libssl 和 libcrypto 版本。macOS 可用 `otool -L bin/someipxd` 查看，Linux 可用 `readelf -d bin/someipxd` 查看。使用 `vendored-openssl` 构建时，OpenSSL 随守护进程静态链接。Linux GNU 包仍需兼容的 glibc。编译 Rust 示例需要 Rust 工具链，编译 C/C++17 示例需要 C/C++ 编译器；依赖源码随包提供，Rust 示例构建不需要下载 crate。

<!-- repository-only:start -->
### 从源码为另一台设备打包

在 macOS 开发机上运行 `brew install zig cargo-zigbuild`。Linux 开发机先安装 Zig，再运行 `cargo install --locked cargo-zigbuild`。以下命令从**完整源码仓库根目录**执行。先在 Linux 目标设备运行 `uname -m` 和 `getconf GNU_LIBC_VERSION`。例如，设备为 aarch64、glibc 为 2.31 时，用以下命令生成对应的 Linux GNU 包：

```sh
rustup target add aarch64-unknown-linux-gnu
sh scripts/package.sh --zigbuild --vendored-openssl --target aarch64-unknown-linux-gnu.2.31
```

`rustup` 使用不带版本后缀的目标名；传给打包脚本的 `.2.31` 指定链接时使用的 glibc 基线，不是设备的内核版本。面向 x86_64 Linux 时，将两条命令中的架构都改为 `x86_64`。首次构建需要下载锁定的 crate，并需要 Perl 和 make 从源码编译 OpenSSL。打包带 glibc 后缀的目标时，脚本用 readelf 或 objdump 检查每个程序和动态库的实际符号版本。要与目标系统的系统 OpenSSL 链接，应提供目标架构的开发库并去掉 `--vendored-openssl`，不要指向开发机的库。

如果只需要编译程序和 C 库，无需生成交付包：

```sh
cargo zigbuild --release --locked --target aarch64-unknown-linux-gnu.2.31 \
  -p someipx-daemon -p someipx-codegen -p someipx-sdk-c --features someipx-daemon/vendored-openssl
```

macOS 仅支持 Apple 芯片。使用 Apple SDK 和 `aarch64-apple-darwin` 目标，不加 glibc 后缀。只给本机打包可直接运行 `sh scripts/package.sh`，默认使用原生工具链和系统 OpenSSL。也可通过 `CARGO_BUILD_TARGET` 指定目标，命令行的 `--target` 优先。

构建 Windows GNU 产物时，先运行 `rustup target add x86_64-pc-windows-gnu`，再用同一条打包命令将目标换为 `x86_64-pc-windows-gnu`。

构建 QNX 产物时不使用上述 Zig 打包命令，需使用厂商提供的 QNX SDP（软件开发平台）、匹配的工具链和目标系统库。

脚本最后打印交付目录、压缩包和校验文件的位置。把压缩包复制到对应的目标系统解压。Linux 和 macOS 可按[快速开始](quickstart.md)运行；交叉打包在开发机上只检查交付内容和 SDK 离线编译。
<!-- repository-only:end -->

Windows GNU 的 C 库文件为 `someipx_sdk_c.dll`、供 GNU 链接器使用的导入库 `libsomeipx_sdk_c.dll.a` 和静态库 `libsomeipx_sdk_c.a`。使用 DLL 的应用需要在运行时找到它，例如将 DLL 放在应用的 EXE 旁边。Windows 平台不支持本地守护进程 IPC，守护进程会报告本地 IPC 不可用；以下运行步骤适用于 Linux 和 macOS。

QNX 目标需结合厂商提供的 QNX SDP 从完整源码仓库构建。

### 编译和运行包内 Rust 示例

先进入 `rust/` 再执行 Cargo，才能加载该目录下的离线源配置。仅指定 `--manifest-path rust/Cargo.toml` 不会让 Cargo 自动读取这个子目录中的 `.cargo/config.toml`。

```sh
(cd rust && cargo build --locked --offline -p someipx-sdk --example application_provider --example application_consumer)
```

示例产物位于包内的 `rust/target/debug/examples/`。返回包根目录后按[快速开始](quickstart.md)启动它们。需要运行 SDK 工作区测试时：

```sh
(cd rust && cargo test --locked --offline --workspace)
```

### 在自己的 Rust 工程中接入

在应用的 `Cargo.toml` 中引用解压目录的绝对路径：

```toml
[dependencies]
someipx-sdk = { path = "/absolute/path/to/sdk/rust/crates/sdk-rs" }
```

[完整消费端示例](api.md#完整消费端示例)使用阻塞连接和非阻塞回调，只需这一项直接依赖。若应用使用 Tokio 异步入口，再添加它所需的 Tokio 依赖和功能。

外部工程不会自动继承 SDK 工作区的 Cargo 配置。若也要使用随包依赖离线构建，在**应用工程**的 `.cargo/config.toml` 中配置源替换，并把下面的路径改成实际解压位置：

```toml
[source.crates-io]
replace-with = "sdk-vendor"

[source.sdk-vendor]
directory = "/absolute/path/to/sdk/rust/vendor"
```

然后在应用工程目录运行 `cargo build --offline`。应用引入的其他依赖或额外功能必须也存在于该依赖目录中。应用自行维护生成的 `Cargo.lock`，后续构建可再加 `--locked`。

### 在 C/C++ 工程中接入

在包根目录，将自己的源文件 `my_app.c` 编译到临时目录。下面使用绝对库路径写入运行时搜索路径，因此程序换一个工作目录也能找到 SDK 动态库：

```sh
SDK_DIR="$(pwd)"
cc -std=c99 -pthread -I"$SDK_DIR/include" my_app.c \
  -L"$SDK_DIR/lib" -lsomeipx_sdk_c -Wl,-rpath,"$SDK_DIR/lib" \
  -o /tmp/my-app
```

源文件可采用 [C 完整示例](api.md#c-完整示例)。动态库为 macOS 的 `libsomeipx_sdk_c.dylib` 或 Linux 的 `libsomeipx_sdk_c.so`；静态链接时直接指定 `lib/libsomeipx_sdk_c.a`，还需按目标系统补充它依赖的系统库。

在 C++17 工程中可直接包含 `include/someipx.hpp`（仅封装 C99 ABI，无需额外运行库，完整支持 `-fno-exceptions` 车规编译选项），也可同时包含由 `bin/someipx-gen --cpp-header` 生成的零外部依赖 C++17 RAII 数据类型编解码头文件（如 `examples/idl/generated/vehicle.hpp`，额外兼容 `-fno-rtti`，完整示例见 `examples/cpp_typed_codec.cpp`）：

```sh
SDK_DIR="$(pwd)"
c++ -std=c++17 -fno-exceptions -pthread -I"$SDK_DIR/include" examples/cpp_application.cpp \
  -L"$SDK_DIR/lib" -lsomeipx_sdk_c -Wl,-rpath,"$SDK_DIR/lib" \
  -o /tmp/cpp-app
```

#### 使用 CMake 与 `pkg-config` 接入

交付包在 `lib/cmake/someipx/` 与 `lib/pkgconfig/` 下提供完全基于相对路径、可随解压目录自由迁移的构建描述文件：
- **CMake**：通过 `-DCMAKE_PREFIX_PATH="$SDK_DIR"` 调用 `find_package(someipx CONFIG REQUIRED)`，即可直接链接动态库目标 `someipx::sdk_c` 或静态库目标 `someipx::sdk_c_static`（自动携带头文件路径与目标平台静态链接所需系统库）：

```cmake
find_package(someipx CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE someipx::sdk_c)
# 静态链接时改用：target_link_libraries(my_app PRIVATE someipx::sdk_c_static)
```

- **`pkg-config`**：将 `PKG_CONFIG_PATH="$SDK_DIR/lib/pkgconfig"` 传入构建环境，使用 `pkg-config --cflags --libs someipx`（静态链接追加 `--static`）自动获取头文件与链接参数。

SDK 文件移动后，CMake 与 `pkg-config` 描述文件无需修改；若使用硬编码 `-rpath` 链接，需重新链接或调整运行时库搜索路径。配置文件路径同样由启动时的工作目录决定；目标 ECU 部署建议使用绝对路径。
