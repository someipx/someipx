# Quick Start: Running a Provider and Consumer

English | [简体中文](../../user/quickstart.md)

[User Manual](README.md) · [Core Concepts](concepts.md) · [Application API](api.md)

This walkthrough starts a consumer first and a provider second, demonstrating asynchronous service discovery, method calls, and field notifications. Run all commands below from the **extracted SDK package root**. The daemon and CLI tool use the prebuilt binaries in `bin/`; only the Rust examples need compilation.

## 1. Prepare Configuration and Build Examples

This walkthrough uses the [bundled example config](../../../examples/sdk-example.toml), which binds `127.0.0.1:30401`. The loopback interface is `lo0` on macOS and `lo` on Linux. Create a temporary copy without modifying the bundled file:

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

Python 3 and the Rust toolchain are required. Example binaries are built under `rust/target/debug/examples/`. Cargo reads the offline vendor configuration from `rust/`; neither the daemon nor the C library needs to be rebuilt.

## 2. Start the Daemon

In Terminal 1, from the same package root:

```sh
bin/someipxd --socket /tmp/someipxd.sock
```

Keep this terminal running. If the socket path is already in use, check which process owns it rather than deleting the socket blindly, or pick another path and update the commands below accordingly.

## 3. Start the Consumer First

In Terminal 2, from the package root:

```sh
rust/target/debug/examples/application_consumer /tmp/someipxd.sock /tmp/someipx-example.toml
```

The terminal prints `consumer started; press Enter to stop`. While the provider is not yet running, you will see an unavailability message containing `offline; application stays running`. The consumer has registered its watch and does not block waiting for the provider.

## 4. Start the Provider and Observe Calls

In Terminal 3, from the package root:

```sh
rust/target/debug/examples/application_provider /tmp/someipxd.sock /tmp/someipx-example.toml
```

The provider prints `business provider ready`. It exposes echo method `1`, fire-and-forget method `4`, event `32769`, and a field composed of Getter `2` / Setter `3` / Notifier `32770` initialized to `7`.

Once the consumer receives the service availability callback, it subscribes to the field and invokes methods `1`, `4`, `3`, and `2`. You will see `submitted request`, `request ... response`, `sent (FF)`, `subscription: State(Active)`, and `field value:` lines. Echo sends `hello`; Setter writes `42`; Getter reads the current value. Because the provider also republishes `7` once per second, notification values may alternate between `42` and `7`, and output order depends on concurrent scheduling.

Press `Ctrl-C` in Terminal 3 to stop the provider; the consumer immediately reports service unavailability. Restarting the provider causes the consumer to receive a fresh `ServiceToken`, resubscribe, and issue calls again (this is the example's availability callback logic, not automatic SDK call replay).

## 5. Inspect Runtime Status and Shut Down

In another terminal at the package root:

```sh
bin/someipxctl --socket /tmp/someipxd.sock status
```

The snapshot under `Ok.Snapshot.value` includes `core_ready`, `applications`, `resources`, `pending_calls`, and `diagnostics`. To shut down cleanly, press Enter in the consumer terminal, stop the provider, and finally press `Ctrl-C` in the daemon terminal.

Both the daemon and applications emit structured single-line logs to `stderr` by default; see [Logs & Diagnostics](runtime.md#logs-and-diagnostics) for log format, dynamic level control, and optional rotating file configuration. Continue with [Core Concepts](concepts.md), [Application API](api.md), or the [Configuration Reference](configuration.md).
