# Bidirectional Interoperability with vSomeIP

English | [简体中文](../../validation/interop.md)

This document explains how to build a standalone vSomeIP 3.8.0 peer, run bidirectional functional and forced-termination (`SIGKILL`) recovery interoperability tests, and review current coverage and limitations. Both sides take turns acting as provider over real network interfaces, checking discovery, methods, events, fields, multicast, SOME/IP-TP, forced-termination recovery, and resource cleanup.

---

## 1. Peer Build and Network Setup

### 1.1 Building the vSomeIP 3.8.0 Peer
<a id="11-building-the-vsomeip-380-peer"></a>

The peer node (`<peer-host>`) requires Git, `curl`, `tar`, CMake, a C++20 compiler, and Python 3. From the repository root:

```sh
ssh <peer-host> 'mkdir -p /path/to/someipx-interop'
scp tests/interop/build_vsomeip.sh tests/interop/vsomeip-*.patch \
  <peer-host>:/path/to/someipx-interop/
ssh <peer-host> 'sh /path/to/someipx-interop/build_vsomeip.sh /path/to/someipx-interop'
```

The build script installs [COVESA vSomeIP 3.8.0](https://github.com/COVESA/vsomeip/tree/3.8.0), Boost 1.85.0, and GoogleTest 1.17.0 into the target directory (no root required) and applies two patches for known vSomeIP 3.8.0 defects:
- `tests/interop/vsomeip-multicast-tp.patch`: Fixes multicast TP receive lookup wrongly using the unicast endpoint and dropping valid multicast segments while preserving unknown-sender rejection.
- `tests/interop/vsomeip-subscription-counter.patch`: Fixes encoding, storage, and ACK/NACK echoing of the 4-bit Subscribe Counter. Verify counter behavior with:

```sh
python3 tests/interop/counter_peer.py \
  --ssh <peer-host> --remote-root /path/to/someipx-interop \
  --output target/vsomeip-counter-check
```

### 1.2 Multicast Route and Host Environment
Both nodes communicate directly over network interfaces (the runner's default parameters `192.168.64.1`/`bridge100` and `192.168.64.2`/`enp0s1` target a macOS host + Linux VM bridge and are overridden via CLI flags on physical NICs); the runner never alters firewall rules or routes and never tunnels traffic over SSH.

- **Linux multicast route for vSomeIP**: vSomeIP 3.8.0 on Linux requires an explicit route covering the SD multicast address (someipx itself works with only the default route):
  ```sh
  sudo ip route add 239.255.43.78/32 dev enp0s1
  ```
- **macOS ARP hold queue**: macOS defaults `net.link.ether.inet.maxhold` to 16 packets per neighbor. If ARP re-resolves mid-burst during a 48-segment 64 KiB UDP TP transmission, packets can drop. Temporarily raise the queue and flush the entry if needed (restore afterward):
  ```sh
  sudo sysctl -w net.link.ether.inet.maxhold=256
  sudo arp -d 192.168.64.2
  ```
  Monitor kernel ARP drops read-only with `python3 tests/interop/neighbor.py --output target/arp-samples.jsonl --seconds 4000`.

---

## 2. Running Bidirectional Functional Interoperability

Build the daemon, CLI, and `network_acceptance` example locally, then run `tests/interop/run_vsomeip.py` (requires packet-capture privileges):

```sh
cargo build --locked -p someipx-daemon -p someipx-sdk --bins --example network_acceptance
python3 tests/interop/run_vsomeip.py \
  --ssh <peer-host> --remote-root /path/to/someipx-interop \
  --output target/vsomeip-interop
```

Override `--ssh`, `--remote-root`, `--local-ip`, `--remote-ip`, and `--local-interface` for your environment. The output directory must be new and stores configs, logs, `wire.pcap`, and `results.json` (plus `failure.json` and non-zero exit on failure).

### Covered Checks
Both directions run identical functional and pcap checks (Service `0x6a61`, UDP `30571`, TCP `30572`, SD `239.255.43.78:30490`, multicast event `239.255.43.79:30573`):
- Dynamic SD Find/Offer discovery and version matching (no static remote routes in someipx);
- Byte-exact UDP and TCP RR calls at 0, 64, 1400, 1401, and 65,536 bytes;
- UDP Fire-and-Forget calls and received-count verification;
- UDP unicast (65,536 B TP), TCP (4,096 B), and UDP multicast (65,536 B TP) event subscriptions;
- Field initial value, Setter, Getter, and update notifications;
- 7-second provider pause to verify TTL expiry, `ServiceToken` invalidation, and recovery;
- Independent pcap verification of Find/Offer, Subscribe/ACK/StopSubscribe, StopOffer, and TP segments.

---

## 3. Running Forced-Termination (`SIGKILL`) Recovery and Stability Tests

Run Release-build forced-termination (`SIGKILL`) injection and sustained traffic (default 1 hour per direction, including 3 pre-run and 1 post-run fast recovery cycles):

```sh
cargo build --release --locked -p someipx-daemon -p someipx-sdk --bins --example network_acceptance
python3 tests/interop/lifecycle.py \
  --ssh <peer-host> --remote-root /path/to/someipx-interop \
  --duration 3600 --restart-rounds 3 --output target/vsomeip-stability
```

The runner sends `SIGKILL` to vSomeIP, the someipx SDK app, and `someipxd` across 0.3 s (within TTL) and 8.2 s (past 7 s TTL) restart windows, verifying disconnect reporting, reconnect, fresh token resubscription, zero data corruption/loss during healthy windows, and zero leaked resources or pending calls in `someipxd` on exit.

---

## 4. Coverage and Known Limitations
<a id="vsomeip-interoperability"></a>

- **Verified (measured on a prior release; `v0.4.0` re-validation pending)**: In a macOS host + Linux VM virtual-NIC environment (with the two vSomeIP 3.8.0 patches applied and the macOS ARP hold queue raised), bidirectional functional interop (with pcap verification) and 1-hour-per-direction endurance with 42 forced `SIGKILL` restarts passed; someipx also passed bidirectional multicast SD and TP events on Linux with no explicit multicast route (default route only). For physical dual-node performance comparisons vs. vSomeIP 3.8.0 see [Performance Validation](performance.md#linux-dual-node-vs-vsomeip).
- **Not yet covered**: `v0.4.0` re-validation, IPv6 interoperability, TLS/DTLS interoperability against third-party stacks, multi-day soak trends, and real automotive ECU hardware links.
