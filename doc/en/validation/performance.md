# Performance, Capacity & Endurance Validation

English | [简体中文](../../validation/performance.md)

This document records the current performance baselines, capacity limits, endurance (soak) results, known bottlenecks, and reproduction commands for someipx. Historical optimization commits live in Git history.

---

## 1. Local Inter-Process Call Baseline
<a id="1-local-ipc-baseline"></a>

Measured on 2026-12-20 on two Linux hosts with daemon, provider, and consumer running in three separate processes. Binaries were cross-compiled with `cargo zigbuild --release --locked --features vendored-openssl` (rustc 1.99.1) and driven via `scripts/performance.py --log-mode console-error` (5 rounds per point, median reported; latencies from the slowest client).

Two call styles are reported:
- **Async await**: Client calls Rust `call().await` with 1 in-flight request per client.
- **Registered callback**: Each client registers one persistent callback reused for every reply (used for vSomeIP comparison).

All 120 local benchmark runs across both hosts used local direct transport (zero centralized forwarding, zero errors, zero timeouts). The daemon ran with 9 default threads at 8.6–9.6 MiB RSS; the provider used 4.4–5.2 MiB RSS. Daemon CPU was `0.00–1.00 µs/call` on x86_64 and `0.00–0.33 µs/call` for 64 B–64 KiB (`33.33 µs/call` at 512 KiB) on ARM64.

### 1.1 Linux x86_64 (28 vCPU, Linux Kernel 6.6.87)

| Case | Payload / Concurrency | Samples/Round | Throughput (calls/s, CV) | P50 (µs) | P95 (µs) | P99 (µs) | Total CPU (µs/call) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Async await | 64 B, 1 client | 100,000 | 13,340 (0.51%) | 74.08 | 79.18 | 99.53 | 75.30 |
| Registered callback | 64 B, 1 client | 100,000 | 11,720 (1.12%) | 85.07 | 95.14 | 122.50 | 83.00 |
| Async await | 1400 B, 1 client | 100,000 | 13,281 (0.99%) | 74.41 | 79.30 | 104.67 | 75.90 |
| Registered callback | 1400 B, 1 client | 100,000 | 11,557 (2.29%) | 85.48 | 92.43 | 120.41 | 84.70 |
| Async await | 64 B, 4 clients | 50,000 | 54,175 (5.79%) | 75.07 | 96.08 | 111.58 | 55.30 |
| Registered callback | 64 B, 4 clients | 50,000 | 43,285 (6.02%) | 93.09 | 116.58 | 132.89 | 70.80 |
| Async await | 1400 B, 4 clients | 50,000 | 49,467 (2.59%) | 81.42 | 108.15 | 138.99 | 60.95 |
| Registered callback | 1400 B, 4 clients | 50,000 | 38,235 (3.07%) | 102.40 | 140.88 | 199.14 | 80.90 |
| Async await | 64 KiB, 1 client | 10,000 | 10,701 (1.35%) | 89.56 | 109.88 | 142.71 | 101.00 |
| Registered callback | 64 KiB, 1 client | 10,000 | 9,573 (2.15%) | 101.40 | 123.39 | 160.52 | 110.00 |
| Async await | 512 KiB, 1 client | 1,500 | 6,023 (2.72%) | 162.08 | 187.12 | 224.23 | 240.00 |
| Registered callback | 512 KiB, 1 client | 1,500 | 5,534 (3.12%) | 171.91 | 207.28 | 247.67 | 240.00 |
| Event fan-out | 64 KiB, 8 subscribers | 400 | 6,203 (6.87%) | 156.65 | 192.21 | 228.59 | 425.00 |
| In-process loopback | 64 B, 1 client | 20,000 | 11,616 (2.00%) | 85.30 | 91.87 | 118.97 | 85.00 |

### 1.2 Linux ARM64 (4-Core Cortex-A72, Linux Kernel 6.18.60, `ondemand`)

| Case | Payload / Concurrency | Samples/Round | Throughput (calls/s, CV) | P50 (µs) | P95 (µs) | P99 (µs) | Total CPU (µs/call) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Async await | 64 B, 1 client | 30,000 | 12,825 (0.62%) | 77.59 | 79.24 | 89.59 | 120.00 |
| Registered callback | 64 B, 1 client | 30,000 | 11,929 (1.57%) | 82.48 | 98.42 | 100.96 | 127.67 |
| Async await | 1400 B, 1 client | 30,000 | 12,283 (0.74%) | 81.03 | 82.74 | 93.22 | 123.33 |
| Registered callback | 1400 B, 1 client | 30,000 | 11,181 (1.93%) | 86.87 | 104.07 | 129.55 | 133.67 |
| Async await | 64 B, 4 clients | 15,000 | 27,759 (1.38%) | 137.11 | 212.10 | 266.47 | 110.50 |
| Registered callback | 64 B, 4 clients | 15,000 | 23,407 (2.06%) | 169.01 | 256.80 | 310.43 | 128.17 |
| Async await | 1400 B, 4 clients | 15,000 | 25,861 (2.21%) | 148.61 | 223.68 | 280.47 | 117.67 |
| Registered callback | 1400 B, 4 clients | 15,000 | 21,965 (1.54%) | 177.79 | 268.25 | 326.32 | 137.83 |
| Async await | 64 KiB, 1 client | 3,000 | 4,900 (2.26%) | 202.57 | 228.53 | 258.88 | 300.00 |
| Registered callback | 64 KiB, 1 client | 3,000 | 4,675 (1.84%) | 208.18 | 242.84 | 272.21 | 310.00 |
| Async await | 512 KiB, 1 client | 600 | 575 (0.69%) | 1,738.73 | 1,800.34 | 1,846.98 | 3,066.67 |
| Registered callback | 512 KiB, 1 client | 600 | 567 (1.26%) | 1,760.91 | 1,809.58 | 1,852.50 | 3,066.67 |
| Event fan-out | 64 KiB, 8 subscribers | 200 | 857 (1.15%) | 1,156.27 | 1,286.75 | 1,371.67 | 3,400.00 |
| In-process loopback | 64 B, 1 client | 10,000 | 12,020 (1.31%) | 81.09 | 90.07 | 97.01 | 126.00 |

### 1.3 Linux ARM64 Local Comparison vs. vSomeIP 3.8.0

5 interleaved rounds (30 pairs total, zero errors): someipx with registered callbacks + local direct transport vs. vSomeIP 3.8.0 with standalone `routingmanagerd`, debounce/max-retention set to `0`, log level `error`. Cells show `someipx / vSomeIP`:

| Payload / Concurrency | Throughput (calls/s) | Delta | P50 (µs) | P95 (µs) | P99 (µs) | Total CPU (µs/call) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 B, 1 client | 11,739 / 9,678 | +21.3% | 82.83 / 99.01 | 98.98 / 117.51 | 102.22 / 123.09 | 128.5 / 161.5 |
| 64 B, 4 clients | 23,222 / 19,543 | +18.8% | 168.72 / 198.05 | 255.10 / 293.04 | 313.82 / 338.91 | 128.5 / 162.8 |
| 1400 B, 1 client | 11,191 / 9,236 | +21.2% | 86.68 / 104.22 | 102.79 / 124.18 | 107.44 / 131.81 | 134.0 / 166.5 |
| 1400 B, 4 clients | 21,806 / 19,098 | +14.2% | 180.62 / 202.53 | 274.73 / 297.54 | 332.89 / 345.23 | 137.2 / 171.0 |
| 64 KiB, 1 client | 4,669 / 2,651 | +76.1% | 210.01 / 373.34 | 245.55 / 431.63 | 276.99 / 474.67 | 315.0 / 510.0 |
| 512 KiB, 1 client | 563 / 291 | +93.7% | 1,772.21 / 3,436.99 | 1,841.35 / 3,503.03 | 1,871.08 / 3,534.93 | 3,100.0 / 4,725.0 |

### 1.4 Multi-Domain Centralized Domain-Sharding Comparison (2026-12-24)
<a id="14-multi-domain-centralized-domain-sharding-comparison"></a>

To measure lock-contention elimination and multi-core scaling after splitting the single global `Mutex<Runtime>` into worker-aligned `DomainShard`s (with lock-free connection queue counters and per-shard padded metrics), 5 interleaved before/after rounds were executed on two physical Linux hosts and across their physical Gigabit Ethernet link using an identical benchmark driver source (`tests/performance/driver.rs` SHA-256 unchanged, `cargo zigbuild --release --locked --target {x86_64,aarch64}-unknown-linux-gnu.2.31 --features someipx-daemon/vendored-openssl`, `rustc 1.99.1`, `zig 0.17.1`, `--log-mode console-error`, median reported, `errors == 0` in every run):

- **Node A (Linux `x86_64`)**: 6-core / 12-thread `x86_64` (up to 4.28 GHz, 13 GiB RAM), Linux Kernel 7.2, glibc 2.44, Gigabit Ethernet.
- **Node B (Linux `ARM64`)**: 4-core Cortex-A72 (1.5 GHz, 3.7 GiB RAM), Linux Kernel 6.18, glibc 2.41, Gigabit Ethernet.
- **Multi-domain centralized workloads**:
  - `multi-domain-rr`: 4 independent domains (`perf-0`–`perf-3`, hashing 1:1 onto 4 workers and 4 `DomainShard`s), 1 TCP echo peer and 2 client sessions per domain (8 clients total), all routed centrally through `someipxd` (`direct.active_grants == 0`, `centralized_calls_forwarded_delta == total_ops`).
  - `multi-domain-events`: 4 independent domains, each served by two collaborative local provider sessions (keeping `direct.active_grants == 0` so local direct channels are bypassed) with 1 local publisher and 2 local subscribers per domain (8 subscribers total), measuring **4-domain collaborative local publish and multi-subscriber centralized delivery** (`DomainShard` enqueueing, `event_bridge` draining, and local subscriber fan-out, rather than cross-host wire subscriptions).

Cells show `single-lock baseline → domain-sharded`:

#### Linux `x86_64` (6-Core, Single-Node 5-Round Medians)

| Scenario (`--workers 4`) | Ops/Round | Throughput (ops/s) | Delta | P50 (µs) | P99 (µs) | Lock Contended | Lock Wait (ms) | 4-Shard Call Split |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `multi-domain-rr` 64 B, 8 clients | 160,000 | 31,269 → 43,573 | +39.4% | 250.4 → 175.0 | 382.4 → 289.6 | 327,675 → 0 | 5,235.95 → 0.00 | `200,446 × 4` |
| `multi-domain-rr` 1400 B, 8 clients | 160,000 | 30,943 → 42,349 | +36.9% | 251.1 → 179.7 | 387.9 → 343.9 | 325,741 → 0 | 5,256.31 → 0.00 | `200,457 × 4` |
| `multi-domain-events` 64 B, 8 subscribers | 40,000 | 33,298 → 34,009 | +2.1% | 115.2 → 113.1 | 190.4 → 185.6 | 14,786 → 0 | 90.24 → 0.00 | `20,143 × 4` |
| `multi-domain-events` 1400 B, 8 subscribers | 40,000 | 33,033 → 33,762 | +2.2% | 116.4 → 113.8 | 191.8 → 187.8 | 14,771 → 0 | 90.50 → 0.00 | `20,144 × 4` |
| Single-domain `network` 64 B, 1 client | 5,000 | 8,629 → 8,612 | -0.2% | 110.7 → 111.0 | 146.8 → 149.0 | 19 → 0 | 0.09 → 0.00 | Active shard |
| Single-domain `network` 1400 B, 1 client | 5,000 | 9,010 → 8,973 | -0.4% | 107.1 → 108.0 | 144.5 → 147.4 | 22 → 0 | 0.09 → 0.00 | Active shard |
| Single-domain direct `ipc` 64 B (`async`), 1 client | 5,000 | 23,894 → 23,442 | -1.9% | 39.6 → 39.9 | 56.8 → 62.0 | 0 → 0 | 0.00 → 0.00 | Tick only |
| Single-domain direct `ipc` 1400 B (`async`), 1 client | 5,000 | 23,190 → 23,147 | -0.2% | 40.6 → 40.9 | 58.7 → 63.9 | 0 → 0 | 0.00 → 0.00 | Tick only |

- **Multi-worker scaling**: On `x86_64`, domain-sharded `multi-domain-rr` scales from `--workers 1` (`20,251` ops/s at 64 B; `19,865` ops/s at 1400 B) to `43,573` and `42,349` ops/s at `--workers 4` (**2.15× and 2.13×**, with measured daemon CPU scaling from `100.0%` to `384.5%` and `376.8%`).

#### Linux `ARM64` (4-Core Cortex-A72, Single-Node 5-Round Medians)

In single-node mode, `someipxd` (~202% CPU) and the co-located 8-client + 4-echo driver process (~198% CPU) saturate all 4 Cortex-A72 cores:

| Scenario (`--workers 4`) | Ops/Round | Throughput (ops/s) | Delta | P50 (µs) | P99 (µs) | Lock Contended | Lock Wait (ms) | 4-Shard Call Split |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `multi-domain-rr` 64 B, 8 clients | 80,000 | 7,811 → 8,603 | +10.1% | 983.9 → 879.7 | 1,896.9 → 1,492.4 | 84,533 → 0 | 6,154.46 → 0.00 | `101,128 × 4` |
| `multi-domain-rr` 1400 B, 8 clients | 80,000 | 7,026 → 7,714 | +9.8% | 1,095.6 → 988.2 | 2,083.8 → 1,639.5 | 83,731 → 0 | 6,532.16 → 0.00 | `101,265 × 4` |
| `multi-domain-events` 64 B, 8 subscribers | 40,000 | 6,884 → 7,669 | +11.4% | 570.9 → 510.3 | 910.9 → 770.2 | 26,473 → 0 | 1,754.86 → 0.00 | `20,649–20,650` |
| `multi-domain-events` 1400 B, 8 subscribers | 40,000 | 6,451 → 7,171 | +11.2% | 609.3 → 544.7 | 1,030.7 → 848.6 | 26,327 → 0 | 1,937.12 → 0.00 | `20,703–20,704` |
| Single-domain `network` 64 B, 1 client | 5,000 | 4,111 → 4,224 | +2.8% | 234.7 → 230.2 | 328.0 → 326.6 | 14 → 0 | 0.13 → 0.00 | Active shard |
| Single-domain `network` 1400 B, 1 client | 5,000 | 3,984 → 3,913 | -1.8% | 242.9 → 249.2 | 337.4 → 348.7 | 18 → 0 | 0.24 → 0.00 | Active shard |
| Single-domain direct `ipc` 64 B (`async`), 1 client | 5,000 | 10,577 → 10,526 | -0.5% | 94.0 → 93.7 | 114.4 → 121.5 | 0 → 0 | 0.00 → 0.00 | Tick only |
| Single-domain direct `ipc` 1400 B (`async`), 1 client | 5,000 | 10,381 → 10,277 | -1.0% | 95.9 → 96.1 | 116.6 → 129.5 | 0 → 0 | 0.00 → 0.00 | Tick only |

- **Multi-worker scaling**: Even with the driver sharing half of the 4-core CPU budget, domain-sharded `multi-domain-rr` on the ARM64 node scales positively from `--workers 1` (`7,612` ops/s at 64 B; `6,796` ops/s at 1400 B) to `8,603` (**+13.0%**) and `7,714` ops/s (**+13.5%**) at `--workers 4`, cutting P99 latency by **21.3%** vs. the single-lock baseline.

#### Physical Gigabit Ethernet Dual-Node 4-Domain 8-Client Centralized RR (ARM64 ↔ `x86_64`, 5-Round Medians)

The `x86_64` node hosted 4 remote TCP SOME/IP echo domains while the ARM64 node ran `someipxd --workers 4` and 8 local C99 SDK clients (1 synchronous in-flight call per client, 24,000 physical-LAN calls/round; aggregate rate is RTT-bounded across 8 synchronous clients):

| Payload | Throughput (calls/s) | P50 (µs) | P95 (µs) | P99 (µs) | Daemon CPU (µs/call) | Lock Contended | Lock Wait (ms) | 4-Shard Call Split |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 64 B | 3,855 → 3,915 (+1.6%) | 2,062.1 → 2,040.5 | 2,496.9 → 2,466.2 | 2,687.9 → 2,629.7 | 283.8 → 269.2 (-5.1%) | 29,213 → 0 | 1,697.19 → 0.00 | `30,746 × 4` |
| 1400 B | 3,519 → 3,576 (+1.6%) | 2,267.9 → 2,236.0 | 2,740.9 → 2,704.2 | 2,938.5 → 2,873.6 | 307.5 → 292.1 (-5.0%) | 27,433 → 0 | 1,749.40 → 0.00 | `30,814–30,815` |

---

## 2. Cross-Host Network Baseline
<a id="2-cross-host-network-baseline"></a>

### 2.1 Physical Wired Dual-Host Comparison vs. vSomeIP 3.8.0 (2026-12-21)
<a id="linux-dual-host-vs-vsomeip"></a>

Client on the `x86_64` node (~1.5 ms base LAN RTT), provider on the ARM64 node (see [Physical Dual-Host Setup](local.md#physical-dual-host-validation), default buffers, all 4 cores pinned to `performance` 1500 MHz to eliminate `ondemand` frequency jitter). 5 interleaved rounds comparing someipx against unmodified [vSomeIP 3.8.0](interop.md#11-building-the-vsomeip-380-peer) (90 measurements total, zero errors), driven by `tests/performance/rr_window.py` with standalone router + echo processes on both stacks (vSomeIP SD disabled, debounce/retention `0`, log level `error`). Provider CPU sums `/proc/<pid>/task/<tid>/schedstat` col 1 across router and echo threads divided by total calls including warmup.

Cells show `someipx / vSomeIP` ("16 in-flight" = pipelined window of 16):

| Transport, Payload, Window | Throughput (calls/s) | Delta | P50 (µs) | Paired P50 Δ (µs) | P95 (µs) | P99 (µs) | Provider CPU (µs/call) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| UDP 64 B, window 1 | 626 / 639 | -2.1% | 1,537 / 1,515 | +31.8 | 1,977 / 1,933 | 2,376 / 2,348 | 205 / 142 |
| TCP 64 B, window 1 | 624 / 632 | -1.3% | 1,549 / 1,526 | +29.1 | 1,965 / 1,931 | 2,379 / 2,358 | 189 / 143 |
| UDP 1400 B, window 1 | 581 / 592 | -1.9% | 1,639 / 1,614 | +28.5 | 2,051 / 2,020 | 2,484 / 2,446 | 217 / 154 |
| TCP 1400 B, window 1 | 576 / 591 | -2.7% | 1,663 / 1,640 | +29.4 | 2,069 / 2,040 | 2,491 / 2,464 | 200 / 152 |
| UDP 64 B, window 16 | 9,547 / 10,618 | -10.1% | 1,679 / 1,494 | +175.9 | 1,777 / 1,601 | 1,865 / 1,666 | 55 / 88 |
| TCP 64 B, window 16 | 9,602 / 10,315 | -6.9% | 1,652 / 1,544 | +102.0 | 1,740 / 1,603 | 1,828 / 1,660 | 58 / 104 |
| UDP 64 KiB, window 1 | 276 / 256 | +7.8% | 3,613 / 3,920 | -270.5 | 3,957 / 4,195 | 4,054 / 4,273 | 1,526 / 1,903 |
| TCP 64 KiB, window 1 | 400 / 396 | +1.0% | 2,491 / 2,516 | -25.5 | 2,595 / 2,621 | 2,720 / 2,687 | 845 / 834 |
| TCP 64 KiB, window 16 | 1,246 / 1,322 | -5.7% | 13,398 / 11,973 | +1,425.8 | 13,694 / 14,173 | 14,990 / 15,928 | 1,054 / 1,456 |

- **Small single-in-flight calls**: Paired P50 delta is steady (+28.5 to +31.8 µs); echo-app CPU matches vSomeIP (70–78 µs vs. 69–77 µs), with the difference in the router daemon (119–139 µs vs. 67–79 µs).
- **Concurrency & large payloads**: At window 16 / 64 B, provider total CPU is 37%–44% lower (55–58 µs vs. 88–104 µs); 64 KiB UDP single-call throughput is +7.8% higher, P50 is 270.5 µs lower, and CPU is 20% lower.
- **Memory**: Both stacks stay at 15–16 MiB provider RSS.

Reverse direction (ARM64 client → x86_64 provider, ~0.3 ms base RTT), 3 rounds (someipx only, zero errors):

| Transport, Payload, Window | Throughput (calls/s) | P50 / P95 / P99 (ms) |
| --- | ---: | ---: |
| UDP 64 B, window 1 | 3,061 | 0.307 / 0.381 / 0.490 |
| TCP 64 B, window 1 | 2,912 | 0.324 / 0.408 / 0.494 |
| UDP 64 B, window 16 | 16,615 | 0.924 / 1.120 / 1.178 |
| TCP 64 B, window 16 | 16,582 | 0.954 / 1.132 / 1.190 |
| UDP 1400 B, window 1 | 2,358 | 0.409 / 0.470 / 0.602 |
| TCP 1400 B, window 1 | 2,248 | 0.431 / 0.495 / 0.613 |
| UDP 64 KiB, window 1 | 211 | 4.675 / 4.922 / 4.993 |
| TCP 64 KiB, window 1 | 465 | 2.148 / 2.245 / 2.303 |
| TCP 64 KiB, window 16 | 1,738 | 9.023 / 9.287 / 10.139 |

### 2.2 Physical Wired Large-UDP Load & 16-Subscriber Events
<a id="physical-gigabit-link-measurements"></a>
<a id="physical-dual-host-tiers"></a>

Tested on the ARM64 ↔ `x86_64` Gigabit link with `tests/acceptance/physical.py --topic udp-load`:

- **64 KiB UDP concurrent echo**: With adequate socket receive buffers (e.g., `net.core.rmem_max >= 4 MiB`) and serial warmup of new UDP 5-tuples, concurrency `4 / 16 / 32` passed with zero drops or timeouts across repeated rounds. Timeouts in misconfigured environments stem from two causes: (1) default `net.core.rmem_max` (212 KiB) cannot hold a ~1.1 MiB 16-way TP reply burst (`RcvbufErrors`); (2) un-warmed UDP flows switching from software to hardware fast-path on intermediate switches interleave segments across sessions, triggering `PRS_SOMEIP_00742` / `00750` superseding (`tp_session_superseded` with 0 kernel drops).
- **16-subscriber 64 KiB unicast events**:

| Rate Tier | ARM64 → `x86_64` | `x86_64` → ARM64 |
| --- | --- | --- |
| 10 / 25 / 50 Hz (~84 / 210 / 419 Mbit/s) | 4800/4800, 0 drops | 4800/4800, 0 drops |
| 50 Hz (16 real SDK receivers) | 4800/4800, 0 kernel drops | 4800/4800, 0 kernel drops |
| 100 Hz (~892 Mbit/s line rate, 4 MiB buffers) | Python receiver 4800/4800 | 16 SDK receivers 10/10 rounds 4800/4800, 0 drops (see [ARM64 100 Hz physical reception](#arm64-100hz-reception)) |
| 200 Hz overload (~1.68 Gbit/s) | Expected drops; recovers immediately to 1600/1600 at 10 Hz | Expected drops; recovers immediately to 1600/1600 at 10 Hz |

#### ARM64 100 Hz Physical Reception (2026-12-27)
<a id="arm64-100hz-reception"></a>

Linux `x86_64` (6 cores, kernel 7.2.15) sent 16-subscriber 64 KiB unicast events to Linux ARM64 (4 Cortex-A72 cores, kernel 6.18.60, `performance` governor) over wired GbE with MTU 1500. Both daemons used Release builds with `--workers 2`; all 16 receive sockets requested 4 MiB each and Linux reported 8 MiB each (none clamped by kernel limits).

Each run warmed up with five publications at 50 Hz, then sent 300 publications of 64 KiB to 16 subscribers per tier (4,800 expected deliveries per round; 3 s per 100 Hz round) across one 50 Hz round and 10 consecutive 100 Hz rounds:

| Rate Tier | Zero-Loss Rounds | Total Delivered | Per-Round Receive Span | Kernel Drops / Session Queue / TP Faults | Consumer Daemon Worker CPU (per round) |
|---|---:|---:|---:|---|---|
| 50 Hz | 1/1 | 4,800/4,800 | 5.988 s | All 0 | `someipx-io-0`: 2.46 s; `someipx-io-1`: 2.28 s |
| 100 Hz | 10/10 | 48,000/48,000 | 2.993–2.999 s | `RcvbufErrors=0`, `session_queue_failure=0`, `tp_session_superseded=0`, `tp_timeouts=0` | `someipx-io-0`: 2.42–2.52 s (15 offloaded UDP/TP receivers); `someipx-io-1`: 2.27–2.71 s (1 local UDP/TP receiver, event bridge, 4 IPC writers) |

Every round recorded zero duplicates and zero payload errors, remaining zero-loss even in rounds where `someipx-io-1` ran on `cpu0` alongside NIC softirqs. All 10 rounds were 3-second bursts; multi-minute or multi-hour continuous near-gigabit endurance remains unmeasured.

#### Offloaded UDP sends and mixed traffic (2026-12-27)
<a id="udp-send-mixed"></a>

Both physical Linux nodes above used Release builds with `--workers 2`. We cross-compiled the same source with `cargo zigbuild --locked --release`, glibc 2.31 targets and `vendored-openssl`. The baseline disabled only idle direct sends and TP batching on associations with offloaded reception. It queued small requests and sent TP segments individually. Both builds shared the same receive, reassembly, deadline and port quarantine logic. Tables show baseline → optimized.

**Send cost.** On each node's loopback interface, a C SDK client kept one UDP association open and used a second association for sequential requests with offloaded reception. A separate native UDP peer validated each complete request and returned 64 B. TP separation was zero. A separate `strace -f -e trace=sendto,sendmsg,sendmmsg` run tracked the daemon, filtering by service, method and message type to exclude warmup. On each architecture, 20 requests of 64 KiB took 960 `sendto` calls before and 40 `sendmmsg` calls after, each accepting 24 segments. Send syscalls fell from 48 to 2 per request (−95.8%). The datagram count stayed at 48.

Timing runs used no tracing. Values are medians of five pairs with alternating execution order. Each round measured 700 requests of 64 KiB after 50 warmups and 5,000 requests of 64 B after 100 warmups. CPU is the change in daemon process CPU time across all threads divided by completed calls. Latency runs from just before SDK submission to entry into the result callback.

| Node | Request | CPU (µs/call) | Calls/s | P50 (µs) | P99 (µs) |
|---|---|---:|---:|---:|---:|
| ARM64 | 64 KiB | 1,458.68 → 1,427.30 | 826 → 844 | 1,183 → 1,152 | 1,451 → 1,439 |
| x86_64 | 64 KiB | 1,054.56 → 503.69 | 1,547 → 2,973 | 629 → 316 | 715 → 422 |
| ARM64 | 64 B | 177.90 → 179.06 | 4,445 → 4,512 | 204 → 200 | 333 → 366 |
| x86_64 | 64 B | 113.77 → 104.09 | 8,125 → 9,135 | 113 → 100 | 145 → 135 |

The 64 KiB requests used less CPU in every pair. The same reduction in syscall count yielded a 2.2% CPU saving on ARM64 and 52.2% on x86_64.

**Wired mixed traffic.** The x86_64 publisher kept the current build throughout. Each round warmed up with five publications at 50 Hz, then published 300 times at 100 Hz, unicasting 64 KiB to each of 16 ARM64 SDK subscribers per publication. Four instances shared each application session. All 16 ARM64 sockets requested 4 MiB of receive space and reported 8 MiB. After subscriptions became active, a 17th UDP association in the same domain carried 64 B requests from the ARM64 C SDK to an x86_64 C SDK echo service returning 64 B. The RR and event applications shared each node's daemon.

We used the pacing criteria in `tests/acceptance/physical_load.py`, the sequence and payload checks in `performance-server`, and a separate temporary RR client. After 96 warmup calls, the client kept one request outstanding, sending the next immediately after each reply. A pilot took 3.80 s for 1,200 calls and exceeded the publication window, so we excluded it. Timed runs issued calls for 2 s and waited for the last response. All started 0.19–0.36 s after publication began and finished before publication ended. Only the ARM64 daemon varied, in the order AB, BA, AB, BA, AB (A is the baseline).

| Pair | Completed calls A → B | RR P99 (ms) A → B | Notifications delivered A → B |
|---|---:|---:|---:|
| 1 | 288 → 345 | 16.39 → 15.20 | 4,800 → 4,800 |
| 2 | 252 → 456 | 16.70 → 8.56 | 4,800 → 4,800 |
| 3 | 230 → 406 | 17.05 → 14.07 | 4,800 → 4,800 |
| 4 | 294 → 299 | 15.98 → 16.05 | 4,800 → 4,800 |
| 5 | 322 → 393 | 15.11 → 14.94 | 4,800 → 4,800 |

Medians across the five pairs: completed 2 s calls rose from 288 to 393 (143.5 → 195.4 calls/s), P50 fell from 6.76 to 4.11 ms, P99 fell from 16.39 to 14.94 ms (improved in 4 of 5 pairs, with noticeable run-to-run spread), and max fell from 19.20 to 16.66 ms. As a no-event control on the same wired link with the 16 subscription sockets idle (five 2 s rounds per build, A → B medians): completed calls 1,095 → 1,069 (547.1 → 534.5 calls/s), P50 1.70 → 1.68 ms, P99 3.31 → 3.30 ms, P99.9 3.70 → 3.51 ms, and max 4.75 → 3.91 ms.

All ten rounds met the pacing criteria. Maximum enqueue lateness was 4.85 ms. Each build delivered 24,000/24,000 notifications, with 300 per subscriber per round and receive spans of 2.996–2.998 s. No duplicates, payload errors or RR timeouts occurred. Neither node recorded any increase in UDP receive or send buffer errors, session queue failures, TP timeouts, superseded sessions, resource rejections or invalid segments. These separate 3 s windows do not establish loss-free sustained operation.

### 2.3 Connected UDP batch reassembly replay
<a id="tp-batch"></a>

In a Linux ARM64 VM (4 vCPUs, kernel 7.0.14, Release), the single-threaded replay took **25.49 ms per 4,800 messages** with one datagram per decoder call and **18.64 ms** with up to 16, a 26.9% reduction in median elapsed time. Each run used the same binary in the order 1, 16, 16, 1. Six runs yielded 12 observations per width.

The input consists of 16 independent reassemblers, each receiving 300 sequential 64 KiB notifications of 48 segments. Each burst contains 24 segments, processed individually or in groups of 16 then 8. Timing includes decoding, membership checks, reassembly, payload comparison and budget release. It excludes socket I/O, IPC and application callbacks. A separate Linux loopback test queues a 48-segment notification followed by a small notification and checks delivery order.

See [ARM64 100 Hz physical reception](#arm64-100hz-reception) for end-to-end delivery. The 26.9% reduction applies only to replay time.

Cross-compile on the development machine:

```sh
cargo zigbuild --locked --release --target aarch64-unknown-linux-gnu.2.31 \
  -p someipx-daemon --features vendored-openssl --tests
```

Copy the executable `someipx_daemon-<hash>` from `target/aarch64-unknown-linux-gnu/release/deps/` to the Linux ARM64 test node as `daemon-tests`. Run there:

```sh
for i in 1 2 3 4 5 6; do
  SOMEIPX_TP_EVENTS=300 ./daemon-tests tp_batch --nocapture --test-threads=1 || exit 1
done
```

---

## 3. Cross-Host Endurance (6-Hour Soak)
<a id="six-hour-physical-soak"></a>

Run on 2026-11-18 for 6 hours on the ARM64 ↔ `x86_64` physical link with bidirectional mixed traffic (64 B / 64 KiB UDP & TCP echo, FF, Fields, unicast/multicast TP & TCP events), injecting malformed packets and missing TP segments every 5 s, alternating `SIGKILL` and graceful provider stops every 240 s, and restarting the forward daemon every 4 cycles while keeping the reverse daemon resident:

- Completed 183,106 mixed traffic cycles, 7,626 malformed/TP-recovery rounds, 78 app restarts per direction, and 19 forward daemon restarts—with zero errors, corruptions, duplicates, reorders, or event gaps during healthy windows.
- 360 per-minute samples showed flattening RSS in the second half; after stopping traffic, apps, resources, and pending calls returned to `0` and FDs dropped back to `16`.

| Resident Daemon | RSS Start / End / Peak (KiB) | Full / Last-3h Slope (KiB/h) | FD Range |
| --- | ---: | ---: | ---: |
| `x86_64` Provider | 10,968 / 16,800 / 16,800 | 266.2 / 35.3 | 16–29 |
| ARM64 Consumer | 8,936 / 13,916 / 14,200 | 562.8 / 67.2 | 16–31 |

---

## 4. Known Bottlenecks and Evaluated Trade-Offs

- **Cross-host single-call fixed overhead**: +29–32 µs P50 vs. vSomeIP 3.8.0 at 64 B / 1400 B stems from daemon-side Tokio task scheduling, per-shard state lock, byte-budget accounting, and single-writer forwarding; echo app CPU is on par.
- **Same-domain multi-client shard serialization**: Partitioning runtime state by network domain eliminates cross-domain lock contention (`lock_contended == 0` under 4 domains × 8 clients at `--workers 4`); multiple local sessions attached to the *same* network domain share that domain's worker and `DomainShard` sequentially by design, contending on the shard lock only when multi-domain applications access that domain from other workers.
- **Cross-process UDS queueing**: Single-writer UDS queueing adds ~22 µs across both hops; idle direct UDS writes were prototyped and rejected due to coordination complexity vs. marginal gain.
- **Sustained near-gigabit endurance**: The four-core Cortex-A72 passed 10 consecutive 3-second rounds at 100 Hz × 16 × 64 KiB with zero drops under `--workers 2` (see [ARM64 100 Hz physical reception](#arm64-100hz-reception)); sustained multi-minute/multi-hour near-gigabit endurance remains to be measured.
- **Unmerged experiments**: Method-pattern indexes, domain-keyed member indexes, inline first-request proxy forwarding, immediate `WouldBlock` vectored retry, direct publish-result pop, idle UDS direct writes, split TCP readers, reused close-notify waits, stack `MaybeUninit` buffers, and empty-buffer TCP fast paths were evaluated and dropped (skipping redundant proxy ACKs was merged).

---

## 5. Reproduction Commands

### Local Mixed Load & Malformed-Input Concurrency
<a id="malformed-input-with-live-traffic"></a>

```sh
cargo build --release --locked
python3 tests/integration/async_load.py --duration 3 --output target/mixed-load.json
python3 tests/integration/loopback_business.py --burst --duration 3
python3 tests/integration/loopback_business.py --network-check --duration 3
python3 tests/integration/full_sessions.py
```

### Automatic local IPC regression checks
<a id="ipc-regression"></a>

**Relative comparison.** The PR job runs the base revision and the proposed merge on the same Linux runner using the same driver. To reproduce on a development machine, run `cargo fetch --locked` and `python3 scripts/performance.py --build-only --output "$DIR"` in each checkout with distinct absolute output directories. Set `BASE_DIR` to the baseline and `BUILD_DIR` to the candidate. Use the same Rust toolchain, driver source and build options.

```sh
python3 scripts/performance.py --scenario ipc-reference \
  --build "$BASE_DIR" "$BUILD_DIR" --output target/ipc-pair.json
python3 scripts/summarize-performance.py --check relative target/ipc-pair.json \
  > target/ipc-summary.json
```

The single client uses both async and registered completion with default workers, console error logging and no rate cap. Each case warms up with 50 calls, then measures 30,000 calls at 64 B and 1400 B or 3,000 at 64 KiB. Five rounds run by default. Each round reverses build and completion order relative to the previous round.

For each case and metric, take the median of the paired percentage changes. A regression requires a change beyond the limit and a worse result in at least 80% of pairs. The relative limits are CI policy, separate from the absolute product targets.

| Metric | Regression threshold |
| --- | --- |
| Calls/s | Decrease > 10% |
| P50 / P99 | Increase > 10% / > 20% respectively |
| Daemon plus applications CPU time per call | Increase > 10% |
| Daemon or provider RSS | Increase > 10% and difference of medians > 1024 KiB for that process |

**Absolute local Q01 check.** Cross-compile the Release binaries on the development machine. Copy `someipxd`, `someipxctl`, the `performance` example and `driver.sha256` (hex SHA-256 of `tests/performance/driver.rs` alone) into `BUILD_DIR` on the reference node. Run the following there with the two Python scripts. The check requires Linux aarch64, four Cortex-A72 cores and the `ondemand` governor. Keep kernel and background load consistent with [the baseline](#1-local-ipc-baseline).

```sh
python3 scripts/performance.py --scenario ipc-reference \
  --build "$BUILD_DIR" --output target/ipc-arm64.json
python3 scripts/summarize-performance.py --check arm64-q01 target/ipc-arm64.json \
  > target/ipc-arm64-summary.json
```

The local [Q01 targets](../requirements.md) apply to each completion method. Compare the medians across rounds for P50 and throughput. Check provider RSS at every end-of-case sample. Cross-ECU throughput and peak RSS require separate measurements.

Exit 0 means pass, 1 indicates regression, and 2 indicates invalid input such as missing rounds, fallback to centralized routing, errors, timeouts, drops or mismatched workloads. Inspect `check.failures` and the per-metric variation coefficients and pair counts in `paired_ipc`. CI retains raw and summary JSON in the `ipc-performance` artifact when available. Reproduce noisy cases on an idle node. Without `--check` the command only summarizes results.

### Local IPC, Multi-Domain Sharding Benchmark & Paired vSomeIP Run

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

### Cross-Host Benchmark, Capacity & Endurance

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

## 6. Untested Scope

- Soak runs beyond 8 hours, continuous single-app endurance, and target automotive ECU / QNX `Q01`–`Q03` qualification.
- `x86_64` local IPC and ARM64 → `x86_64` cross-host comparisons against vSomeIP 3.8.0, and cross-host multi-domain remote wire event-subscription throughput benchmarks (`multi-domain-events` above measures same-host 4-domain collaborative publish and centralized delivery).
- Physical link-down pulls, sustained fragment floods, and malformed-traffic concurrency over TLS/DTLS.
