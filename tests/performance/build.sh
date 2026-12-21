#!/bin/sh
# Run from repository root; output stays separate from interop builds.
set -eu
out=${1:-target/performance-tools}
mkdir -p "$out"
# Use the product lockfile and release profile; a generated standalone Cargo
# project otherwise benchmarks a different dependency graph and optimizer.
cargo build --locked --release -p someipx-sdk --example performance-server --example performance-capacity
for tool in performance-server performance-capacity; do
    cp "target/release/examples/$tool" "target/release/$tool"
done
if [ -n "${VSOMEIP_PREFIX:-}" ]; then
 c++ -std=c++17 -O3 -Wall -Wextra -Werror -I"$VSOMEIP_PREFIX/include" tests/performance/server.cpp -L"$VSOMEIP_PREFIX/lib" -Wl,-rpath,"$VSOMEIP_PREFIX/lib" -lvsomeip3 -pthread -o "$out/vsomeip-performance-server"
 c++ -std=c++20 -O3 -Wall -Wextra -Werror -I"$VSOMEIP_PREFIX/include" tests/performance/ipc_client.cpp -L"$VSOMEIP_PREFIX/lib" -Wl,-rpath,"$VSOMEIP_PREFIX/lib" -lvsomeip3 -pthread -o "$out/vsomeip-performance-ipc-client"
fi
