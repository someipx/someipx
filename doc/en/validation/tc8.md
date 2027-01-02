# TC8 SOME/IP Server and ETS Testing

English | [简体中文](../../validation/tc8.md)

This document explains how to run the automated conformance suites based on OPEN Alliance *Automotive Ethernet ECU Test Specification Layer 3–7* v3.0—§5.1.5 Server (93 cases) and §5.1.6 ETS (137 cases)—including baseline declarations, DUT control hooks, and current validation status.

Server tests live under `tests/tc8/server/`, ETS tests under `tests/tc8/ets/`, and the shared wire codec at `tests/tc8/wire.py`.

---

## 1. Running the §5.1.5 Server Tester
<a id="running-515-server-tester"></a>

The Server Tester is a standalone Python 3.9+ harness with zero dependency on someipx code; it drives any SOME/IP DUT via control commands and raw UDP/TCP/multicast frames.

### 1.1 Checking and Testing a Generic DUT
Copy the [parameter template](../../../tests/tc8/server/parameters.json), fill in your lab addresses and serialized payloads, validate strictly, and run:

```sh
cp tests/tc8/server/parameters.json /tmp/tc8-parameters.json
python3 tests/tc8/server/tester.py check --config /tmp/tc8-parameters.json --strict
python3 tests/tc8/server/tester.py run \
  --config /tmp/tc8-parameters.json \
  --output /tmp/tc8-server-results.json
```

List all 93 cases, inspect the execution plan offline, or run a single case:

```sh
python3 tests/tc8/server/tester.py list
python3 tests/tc8/server/tester.py plan --output /tmp/tc8-server-plan.json
python3 tests/tc8/server/tester.py run --config /tmp/tc8-parameters.json \
  --case SOMEIPSRV_FORMAT_01 --output /tmp/tc8-format-01-results.json
```

### 1.2 Testing someipx Across Two Nodes
The [runner script](../../../tests/tc8/server/run_someipx.py) launches `someipxd` and the `tc8_server` example locally and deploys the standalone Python tester on the peer node over SSH (SOME/IP packets traverse real NICs; SSH is used only for control and result collection):

```sh
cargo build --locked -p someipx-daemon --bins
cargo build --locked -p someipx-sdk --example tc8_server

python3 tests/tc8/server/run_someipx.py \
  --tester-ssh <tester-host> \
  --server-ip <server-ip> --tester-ip <tester-ip> \
  --interface <interface> \
  --output-dir target/tc8-server-run
```

Service definitions live in `tests/tc8/server/someipx_service.xml` (two services, multiple instances, methods, fields, and cyclic events). The output directory must not exist yet and collects `results.json`, captures, and logs; pass `--case` to filter.

### 1.3 Protocol Baseline and Capability Declaration
The `assessment` section in `parameters.json` declares the DUT's baseline and receive policy up front (never auto-adjusted from test outcomes):

```json
"assessment": {
  "protocol_baseline": "R24-11",
  "find_response_mode": "half_cycle_multicast",
  "find_without_unicast_flag": "multicast_reply",
  "someip_receive_return_code": "low_6_bits"
}
```

- `protocol_baseline`: `R4.1.3` or `R24-11`.
- `find_response_mode`: `unicast` or `half_cycle_multicast` (someipx default).
- `find_without_unicast_flag` & `someip_receive_return_code`: default to `multicast_reply` and `low_6_bits`, making all 93 Server cases applicable. Passing `--find-without-unicast-flag ignore --someip-receive-return-code full_byte` to `run_someipx.py` tests strict R24-11 mode (see [Configuration Reference](../user/configuration.md#domain-protocol-interoperability-options) and [Standards Conformance](../standards.md#default-domain-protocol-interoperability)), marking `SD_BEHAVIOR_04` and `SOMEIPSRV_RPC_07` as `NOT_APPLICABLE` (91 applicable cases).

### 1.4 External DUT Control Hook
When `control.command` is configured, the tester writes JSON on stdin for each start/stop step (`command`: `"start"`/`"stop"`, `service_id`, `instances`, `transport`, `shared_port_with_service_id`, etc.). Exit code `0` signals success; non-zero with stderr explains failure. On failure or interrupt, the tester automatically runs cleanup stop steps.

### 1.5 Result Statuses and Tester Self-Tests
Status meanings: `PASS` (all assertions passed), `FAIL` (wire, timing, or silence violation), `ERROR` (control/runtime error), `BLOCKED` (missing prerequisite), `NOT_APPLICABLE` (excluded by declared baseline/policy; not counted as pass), `NOT_RUN` / `ABORTED`.

Run the tester's own unit tests:

```sh
python3 -m unittest discover -s tests/tc8/server -p 'test_*.py' -v
```

### 1.6 Clarifications and Corrections for §5.1.5 Cases
<a id="server-case-clarifications"></a>

Against AUTOSAR R24-11 and the TC8 text, 7 cases with specification ambiguities or missing prerequisites apply explicit documented corrections:
- **SD_MESSAGE_07**: Offer TTL governs receiver cache expiry, not server shutdown; under `CYCLE-INTV < TTL`, checks timely renewal and continuous availability.
- **SD_MESSAGE_11 & BASIC_03**: Per `PRS_SOMEIPSD_00846`, checks Field initial values on the client port from Subscribe rather than the provider port from Offer.
- **SD_BEHAVIOR_01**: Fixes the misprinted µs/ms unit, keeping strict open bounds `2 * REP-BASE-INTV ± ToleranceTime`.
- **SD_BEHAVIOR_03**: Applicable only when `PRS_SOMEIPSD_00423` half-cycle multicast is declared; waits until Offer age enters `[half_cycle, cycle)` before sending Find and re-anchors on intervening Offers.
- **SOMEIPSRV_RPC_07 & SD_BEHAVIOR_04**: Applicability follows declared return-code and `U=0` Find policies.
- **SOMEIPSRV_RPC_13**: Waits for both services to finish Initial Wait and send startup Offers before sending Find, asserting combined multi-service packing only when a single message carries both services.

---

## 2. Running §5.1.6 ETS Locally
<a id="running-516-ets-locally"></a>

The [ETS runner](../../../tests/tc8/ets/run_ets.py) starts one resident `someipxd` for the entire suite and drives both Rust and C99 providers (selectable via `--provider rust` / `--provider c99`) sequentially across the [case catalog](../../../tests/tc8/ets/ets_cases.json).

### 2.1 Building and Running
From the repository root (or an extracted native SDK package):

```sh
cargo build --offline --locked -p someipx-daemon -p someipx-sdk-c
cargo build --offline --locked -p someipx-sdk --example tc8_ets

# Run specific cases or omit --case to run the entire catalog
python3 tests/tc8/ets/run_ets.py --case SOMEIP_ETS_034 --case SOMEIP_ETS_149
```

`ETS_034` and `ETS_149` use general Profile P04 at offset 64 bits. The independent Python peer extracts bytes 8–15 from actual wire frames and computes CRC-32/AUTOSAR over header fields, E2E length, counter, Data ID, and payload. `ETS_034` calls UDP method 11 checking echo, repeat, delta-counter jump, bad CRC, bad Data ID, header-field mismatch rejection, and normal recovery; `ETS_149` waits for Eventgroup 2 ACK, triggers event `0x8004` via method 6, and validates the notification with its actual Session ID. These cases verify wire-byte parity between local Rust/C99 providers and an independent peer; for real CP/AP peer status see [Implementation Progress](../progress.md).

- **Port & multi-IP prerequisites**: `ETS_041`/`ETS_050` require local UDP port `30492` free; `ETS_120` and `ETS_162` require a second local IPv4 address via `SOMEIPX_ETS_ALTERNATE_IP=<alt-ip>` (skipped if unset).
- **Reports**: Written to a new directory under `target/validation/` (or `--output-dir`), with `summary.json` and per-case hex traces and verdicts:
  - `PASS`: Matches original TC8 expectation;
  - `PASS_WITH_CORRECTION`: Passes with corrected setup steps (e.g., explicit subscription);
  - `DIFFERS_FROM_TC8`: Differs due to TC8 vs. R24-11 conflict or documented default policy (see [Standards Conformance](../standards.md#tc8-reference-interface-and-specification-differences)).

### 2.2 Standalone SD Session ID Wrap Check
<a id="22-standalone-sd-session-id-wrap-check"></a>

```sh
python3 tests/tc8/ets/run_ets.py --case SOMEIP_ETS_152
```

Keeps the 400 ms Offer cycle, synchronizes with a fresh multicast Offer, and sends sequential Finds from a fresh UDP peer socket. Per [AUTOSAR R24-11 SOME/IP-SD](https://www.autosar.org/fileadmin/standards/R24-11/FO/AUTOSAR_FO_PRS_SOMEIPServiceDiscoveryProtocol.pdf) clauses 00255, 00256, and 00631, multicast announcements and unicast replies maintain separate Session ID / Reboot counters, so multicast Offers never substitute for unicast replies. A primer Find for an undeployed service offsets the tester's own Session ID so echoing the Find header fails immediately.

All 65,537 unicast Offers are verified one-by-one: `1..=0xFFFF` with `Reboot = 1`, followed by `0x0001` and `0x0002` with `Reboot = 0`. Both Rust and C99 providers pass this check.

---

## 3. Current Validation Status and Limits
<a id="tc8-validation-status"></a>

- **§5.1.6 ETS local default subset (135 cases, `v0.4.0`)**: `scripts/test.sh` skips `ETS_120` and `ETS_162` when `SOMEIPX_ETS_ALTERNATE_IP` is unset and executes the remaining 135 cases across both Rust and C99 providers; verified on macOS ARM64 on `v0.4.0`.
- **§5.1.6 ETS full catalog (137 cases, prior release; `v0.4.0` re-validation pending)**: With an alternate local IPv4 configured, both Rust and C99 providers executed all 137 cases: 115 `PASS` (including `ETS_152`), 11 `PASS_WITH_CORRECTION`, 11 `DIFFERS_FROM_TC8`, zero skips or failures.
- **§5.1.5 Server (93 cases, prior release; `v0.4.0` re-validation pending)**: All 93 corrected checks passed cross-VM under the default receive policy; 91 applicable cases passed under strict R24-11 mode (`SD_BEHAVIOR_04` and `SOMEIPSRV_RPC_07` marked `NOT_APPLICABLE`).
- **Scope**: Validated on local and virtual NICs; target automotive ECU Server/ETS qualification and commercial CP/AP E2E peer interoperability remain pending.
