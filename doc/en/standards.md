# SOME/IP Standards Conformance & Traceability

English | [简体中文](../standards.md)

This document records the SOME/IP specification baseline followed by someipx, how standard clauses are referenced in source code, per-topic conformance scope, TC8 interoperability differences, and intentional product deviations.
<!-- repository-only:start -->
For functional requirements see [requirements.md](requirements.md), and for per-requirement status see [progress.md](progress.md).
<!-- repository-only:end -->

---

## Specification Baseline

someipx targets the core protocol specifications published in **AUTOSAR Foundation R24-11**:

- **[SOME/IP Protocol Specification](https://www.autosar.org/fileadmin/standards/R24-11/FO/AUTOSAR_FO_PRS_SOMEIPProtocol.pdf)**: Message header format, Methods, Events, Fields, and SOME/IP-TP segmentation/reassembly.
- **[SOME/IP Service Discovery Protocol Specification](https://www.autosar.org/fileadmin/standards/R24-11/FO/AUTOSAR_FO_PRS_SOMEIPServiceDiscoveryProtocol.pdf)**: SOME/IP-SD Offers, Finds, Subscribe/ACK/NACK negotiation, and Endpoint Options.
- **[E2E Protocol Specification](https://www.autosar.org/fileadmin/standards/R24-11/FO/AUTOSAR_FO_PRS_E2EProtocol.pdf)**: Protection headers, sequence counters, CRCs, and reception state machines.

Standard-conforming behaviors and intentional product deviations are clearly separated below (for example, default Find-reply interoperability differs from strict R24-11 mode).

> [!NOTE] Secure Transport Scope
> TLS over TCP and DTLS over UDP are extended transport-security capabilities outside the AUTOSAR SOME/IP protocol specs above; see [design.md](design.md) for their design.

---

## Clause IDs and Source Comment Conventions

Every AUTOSAR requirement carries a unique identifier:
- SOME/IP protocol clauses: `PRS_SOMEIP_00746`
- Service Discovery clauses: `PRS_SOMEIPSD_00464`
- End-to-end protection clauses: `PRS_E2E_00920` (use-case and mapping clauses: `PRS_E2E_UC_00238`, `PRS_E2E_USE_00741`)

Source comments on protocol-relevant code cite the exact clause ID and summarize the behavior:

```rust
// PRS_SOMEIP_00746: Clear the TP flag and recompute Length after reassembly completes.
```

- **Range citations**: Consecutive clauses use range notation (e.g., `PRS_SOMEIPSD_00126..00129`).
- **Intentional deviations**: Explicit trade-offs document the reason and reference this file (e.g., `// PRS_SOMEIP_00749: Intentional deviation; see doc/standards.md.`).
- **Authoritative specification**: Refer to the official AUTOSAR PDFs for authoritative normative wording; this document summarizes topic scope, conformance, and intentional deviations.

---

## Conformance Overview by Protocol Topic

The table below summarizes specification sections, core implementation paths, and conformance scope by protocol topic (`crates/wire`, `crates/protocol`, `crates/codegen`, and `crates/sdk-rs` ship in the SDK package; `crates/daemon`, `crates/transport`, and `crates/platform` refer to internal daemon modules in the source workspace):

| Protocol Topic | Spec Section | Core Implementation | Conformance Scope & Deviations |
| --- | --- | --- | --- |
| Header, Message Types & Return Codes | FO §4.1.2–§4.1.3 | `crates/wire/src/lib.rs`, `crates/wire/src/protocol.rs` | Covers the 16-byte header, protocol/interface versions, `RESPONSE`/`ERROR` and return-code validation, and internal reserved-code rejection; return-code reception defaults to interop mode (see [Intentional Deviations](#intentional-deviations)) |
| Data Types & Serialization | FO §4.1.4–§4.1.5 | `crates/wire/src/codec.rs`, `crates/codegen/src/` | Covers integer bitfield carriers (00300), network-order lengths/tags (00759), plain vs. tagged union lengths (00126, 00229), dynamic arrays & TLV skipping (00114, 00205, 00217), TLV length-width inheritance (00241–00244), and payload-offset alignment (00569, 00611); oversized dynamic arrays fail strictly (see [Intentional Deviations](#intentional-deviations)) |
| UDP Transport & Multi-Message Datagrams | FO §4.2.1–§4.2.1.1 | `crates/transport/src/datagram/mod.rs`, `crates/wire/src/lib.rs` | Covers multi-message UDP datagram framing, per-message error handling, and continued parsing of subsequent valid messages in the same datagram |
| TCP Transport & Stream Framing | FO §4.2.1.2 | `crates/wire/src/lib.rs`, `crates/platform/src/lib.rs`, `crates/daemon/src/async_gateway/mod.rs`, `crates/daemon/src/outbound/mod.rs` | Covers Length-delimited TCP stream framing and reassembly, in-stream error recovery, client connection reuse, and reconnect recovery |
| SOME/IP-TP Segmentation & Reassembly | FO §4.2.1.4 | `crates/wire/src/tp.rs`, `crates/daemon/src/outbound/mod.rs`, `crates/daemon/src/async_gateway/mod.rs` | Covers segment alignment, TP flag clearing and length recomputation, session superseding, and optional domain/service/member-level segment separation `tp_separation_time_us` (`PRS_SOMEIP_00731`); accepts bounded out-of-order segments (see [Intentional Deviations](#intentional-deviations)) |
| Methods & Deferred Responses | FO §4.2.2–§4.2.3 | `crates/protocol/src/call/mod.rs`, `crates/protocol/src/outbound.rs`, `crates/daemon/src/execution.rs`, `crates/daemon/src/outbound/mod.rs` | Distinguishes RR and FF semantics, supporting async deferred replies, Session ID wrap epoch rotation (`PRS_SOMEIP_00521`), late-reply isolation, and overload protection |
| Events, Notifications & Fields | FO §4.2.4–§4.2.5 | `crates/protocol/src/subscription/mod.rs`, `crates/protocol/src/field.rs`, `crates/protocol/src/service/mod.rs`, `crates/daemon/src/event_bridge/mod.rs` | Covers shared subscription coalescing, Eventgroup membership constraints, collaborative-provider withdrawal protection, and Field initial-value synchronization |
| Message Errors & Malformed Input | FO §4.2.6, §6.2 | `crates/wire/src/lib.rs`, `crates/daemon/src/async_gateway/mod.rs` | Covers invalid Getter payload rejection, `E_NOT_READY` replies for unavailable services, and malformed-frame / out-of-bounds rejection |
| SD Message, Entry & Option Formats | SD §5.1.2.2–§5.1.2.4 | `crates/wire/src/sd.rs`, `crates/protocol/src/sd/mod.rs`, `crates/protocol/src/sd/options.rs`, `crates/transport/src/discovery/mod.rs` | Covers SD header, Flags, Entry/Option array bounds, and IPv4/IPv6 Endpoint/Multicast Option formats; safely ignores Load Balancing Options as Discardable (see [Intentional Deviations](#intentional-deviations)) |
| SD Offer, Find & Subscribe Entries | SD §5.1.2.5 | `crates/protocol/src/sd/mod.rs`, `crates/protocol/src/sd/timing.rs`, `crates/transport/src/discovery/mod.rs` | Covers Offer/StopOffer, Find, Subscribe/StopSubscribe, and ACK/NACK entry semantics plus Initial Wait, Repetition, Main Phase, and silent Main Phase timing |
| SD Processing & ACK/NACK | SD §5.1.4.6 | `crates/protocol/src/sd/mod.rs`, `crates/protocol/src/sd/options.rs`, `crates/transport/src/discovery/mod.rs`, `crates/daemon/src/discovery/mod.rs` | Covers peer reboot detection, entry/option reference validation, and ACK/NACK replies; applies protective silence beyond the per-domain peer cap and defaults `Find` with `Unicast Flag = 0` to interop reply mode (see [Intentional Deviations](#intentional-deviations)) |
| SD Subscriptions, Initial Values & TTL | SD §5.1.6 | `crates/protocol/src/sd/mod.rs`, `crates/protocol/src/subscription/mod.rs`, `crates/transport/src/discovery/mod.rs`, `crates/daemon/src/event_bridge/mod.rs` | Covers subscription TTL renewal/expiry, pre-ACK sample isolation, ordered Stop/Subscribe replies, and initial-value delivery; bounded by the per-domain peer admission cap (see [Intentional Deviations](#intentional-deviations)) |
| E2E Protection (12 Profiles & State Machine) | E2E §6.7–§6.20 | `crates/wire/src/e2e/`, `crates/sdk-rs/src/e2e/mod.rs` | Covers 8 general profiles (P04/P05/P06/P07/P08/P11/P22/P44), 4 method profiles (P04m/P07m/P08m/P44m), SOME/IP wire coverage mapping, and reception state machines (see [Section 4](#4-e2e-protection-scope)) |

---

## Detailed Protocol Conformance Notes

### 1. Client Transport Reuse and Lifecycle
- **Shared association (`PRS_SOMEIP_00707`, `00943`)**: Methods, events, and notifications for a service share one physical TCP connection or UDP unicast association. A unified connection manager and decoder demultiplexes multiple services on the same endpoint cleanly.
- **Independent lifecycle (FO §4.2.1.2)**: Clients close a TCP connection only after the last local user exits. A server's StopOffer does not force-close active client TCP connections.

### 2. Service Discovery Timing and Multicast
- **Multicast target & port binding (`PRS_SOMEIPSD_00500`, `00501`, `00600`, `00601`)**: Cyclic Offers and Finds use the SD multicast target and default to `SD_PORT` for both local and destination ports. Asymmetric `local_port` is allowed for testing with an explicit warning.
- **Initial Wait, silent Main Phase, & half-cycle multicast (`PRS_SOMEIPSD_00356`, `00404–00413`, `00421–00423`, `00434`)**: Incoming Finds are ignored during random Initial Wait. In Main Phase with `cyclic_offer_ms > 0`, Finds arriving `< cyclic_offer_ms / 2` after the last Offer receive a unicast Offer, while Finds arriving `>= cyclic_offer_ms / 2` receive a multicast Offer and reset the cyclic timer. With `cyclic_offer_ms == 0`, periodic multicast Offers stop after Repetition Phase (requiring `ttl_seconds = 0xFFFFFF` in SD-enabled domains), half-cycle multicast is disabled, and valid Finds with `Unicast Flag = 1` receive unicast Offers.
- **Peer reboot detection (`PRS_SOMEIPSD_00430`, `00435`, `00449`)**: Session ID and Reboot flag tracking detects reboots; on reboot or StopOffer, clients halt active Finds, clear stale routes, and await fresh Offers.
- **Interleaved Offer renewal and Stop/Subscribe ordering (`PRS_SOMEIPSD_00449`, `00462`, `00463`, `00577`)**: Clients renew subscriptions on incoming Offers and send StopSubscribe/Subscribe recovery when ACKs are missing; servers flush queued ACKs before processing subsequent unicast StopSubscribes so batched input does not generate spurious NACKs, while registration IDs guard against stale deliveries under real backpressure.

### 3. Response Types and Field Initial Values
- **`RESPONSE` vs. `ERROR` (`PRS_SOMEIP_00901`, `00902`, `00903`)**: Non-zero return codes may still use `RESPONSE` with normal payloads, while `ERROR` carries extended error details. Both Rust and C SDKs preserve this distinction explicitly.
- **Eventgroup membership (`PRS_SOMEIP_00365`)**: Every Eventgroup must contain at least one event or Field notifier; static multicast addresses cannot stand in for members.
- **Field initial-value synchronization (`PRS_SOMEIP_00909`)**: Newly activated subscriptions receive the Field's current initial value; collaborative providers regaining readiness also re-send the latest initial value to active subscribers.

---

### 4. E2E Protection Scope
<a id="4-e2e-protection-scope"></a>

R24-11 E2E §6.7–6.14 and §6.16–6.19 define the 8 general profiles (`P04`, `P05`, `P06`, `P07`, `P08`, `P11`, `P22`, `P44`) and 4 method profiles (`P04m`, `P07m`, `P08m`, `P44m`) implemented by someipx. `P44` shares `P04`'s header layout but supports payloads beyond 4 KiB. Although the `P44m` table lists 65,536 bytes as a ceiling, its wire length field is 16-bit, so unrepresentable 65,536-byte lengths are rejected. Method headers use Request/Response types with error replies distinguished by Message Result; notifications use general profiles. `P11` uses adjacent CRC and counter bytes and supports both Data ID modes (`00583`).

**Wire coverage over SOME/IP.** Per `PRS_SOMEIP_00941` and `PRS_E2E_UC_00238`, general profiles protect `message[8..]` (Client ID, Session ID, Protocol Version, Interface Version, Message Type, Return Code, and full payload, excluding the CRC field itself per profile rules), with a default offset of 64 bits so the header immediately follows Return Code. `P04`, `P05`, `P06`, `P07`, `P11`, `P22` (listed in `PRS_E2E_UC_00239`) as well as `P08` and `P44` share this mapping. Per `PRS_E2E_USE_00741`, the four method-specific profiles protect payload bytes only, with offset `0` at the payload start.

When a method uses a general profile, the server reuses the validated request counter to protect normal or error replies. Per §9.2, standard profiles use max counter jump on the server and `1` on the client. For outbound general-profile E2E method calls, the daemon tracks the highest Session ID sent per `(service_id, method_id, client_id)` within the current transport epoch; per `PRS_SOMEIP_00521` / `PRS_SOMEIP_00932`, wrapping `65535 -> 1` waits for in-flight calls to drain and rotates the ephemeral UDP port (quarantining the retired socket) or TCP/TLS/DTLS connection so late responses cannot alias the wrapped request.

Single-frame mapping per E2E §6.20 (`00920`) counts both `OK` and `OKSomeLost` as successes; repeated, wrong-sequence, and no-data results are not CRC errors. Reception state machines compute per-state windows (`Init`, `Valid`, `Invalid`), extended invalidation, and shared NoData/Init counters per `01437`.

### 5. TC8 Reference Interface and Specification Differences
<a id="tc8-reference-interface-and-specification-differences"></a>

OPEN Alliance *Automotive Ethernet ECU Test Specification Layer 3–7* v3.0 (§5.1.4 ETS interface, §5.1.5 Server suite, §5.1.6 ETS suite) contains cases targeting older baselines or internal contradictions. The following ETS cases have documented differences from the TC8 text ("Protocol" = R24-11 `PRS_SOMEIP_`, "SD" = `PRS_SOMEIPSD_`):

| ETS Case (Page) | Specification Basis or Contradiction | someipx Behavior & Test Handling |
| --- | --- | --- |
| 003 (565) | Steps name scalar `echoUINT8`, while pass criteria expect dynamic-array length truncation (Protocol 00375, 00107, 00377) | Tested with an array method: declared length 2 with `abc` returns `ab`; declared length exceeding bytes fails |
| 008 (567) | Steps expect in-order output, while §5.1.4.4 interface table specifies reversed output order | Follows interface table: nine values encoded in reversed order |
| 044 (578) | Synopsis requires dropping a stray trailing byte after terminator (Protocol 00085, 00086, 00092) | Codec ignores stray odd trailing byte (declared 7 re-encodes as 6); complete terminator remains required |
| 047 (580) | Expects ignoring one extra byte without clarifying check order against fixed-string limit (00086, 00911, 00912); ETS_063 rejects >64-byte fixed strings | Enforces 64-byte limit on received field length first (65-byte fails); valid shorter strings ignore stray trailing byte and zero-pad to 64 bytes |
| 059 (587) | Wrong-version FF must not reply (00189), while later steps expect `resetInterface` to keep written value, conflicting with ETS_146 | Wrong-version FF stays silent and leaves Field unchanged; valid reset restores initial value `07` |
| 064 (590) | TC8 rejects UTF-16 fixed strings shorter than 64 bytes; Protocol 00373, 00912, 00913 allow properly terminated shorter strings | Accepts valid 62-byte terminated UTF-16BE string and replies zero-padded to 64 bytes |
| 066 (591) | TC8 rejects short UTF-8 fixed strings; same clauses apply | Accepts valid 63-byte terminated UTF-8 string and replies zero-padded to 64 bytes |
| 067 (591) | Expects empty dynamic array with zero bytes; Protocol 00375, 00107, 00377 require length field | Defaults to 4-byte length prefix (`00 00 00 00`) |
| 114 (626) | Sends two Subscribes while declaring length for only one (SD 00264, 00265, 00130, 00234; within packet per 00803) | Replies NACK only for the first Subscribe within declared bounds without reading past the array |
| 123 (632) | TC8 expects NACK; SD 00803 requires discarding the whole packet when entry array exceeds packet length | Discards packet silently |
| 124 (633) | Synopsis claims in-bounds array, but step constructs out-of-bounds length expecting NACK | Triggers SD 00803; discards silently |
| 125 (633) | Entry array length is 0 (SD 00265, 00270, 00394 require NACK to identify the rejected Subscribe) | With 0 entries, no Subscribe can be identified; drops silently |
| 130 (636) | ETS & §5.1.5 expect reply to multicast Find with Unicast Flag=0; R24-11 SD 00843 requires ignoring | Replies via multicast by default for interop; set `ignore` in domain config for strict SD 00843 |
| 135 (638), 153 | TC8 permits NACK or silence | Bounds check identifies Subscribe within declared length and sends NACK; test asserts NACK |
| 139 (642) | Option array too short to read referenced Subscribe option (SD 00265, 00130, 00234, 00566) | Identifies complete Subscribe entry and replies NACK due to missing option |
| 176 (663) | Two consecutive Subscribes with extra trailing bytes expecting ACK for both (SD 00153, 00265, 00273) | Parses complete options and returns ACK for both |
| 178 (664) | Synopsis says wrong Message ID is not SD, yet step expects SD NACK (SD 00151, 00152, 00188, 00393) | `ffff:8101` does not enter SD handling; no reply |

In addition, the ETS harness fills minor missing setup steps in a few cases (e.g., ETS_001/002 use an array method to test length fields; ETS_081/082/103/104/105/155 subscribe explicitly after activating the client; ETS_120/162/163 adjust ACK addresses and disallowed loopback addresses).
<!-- repository-only:start -->
See [TC8 validation documentation](validation/tc8.md#running-516-ets-locally) for execution instructions.
<!-- repository-only:end -->

---

## Intentional Deviations and Design Trade-Offs
<a id="intentional-deviations"></a>

For robustness and bounded memory in automotive deployments, someipx makes the following explicit trade-offs:

### 1. Bounded Out-of-Order SOME/IP-TP Reassembly (`PRS_SOMEIP_00749` Deviation)
- **Standard**: Suggests cancelling reassembly immediately if any segment arrives out of order.
- **someipx**: Minor segment reordering is common across switched automotive Ethernet fabrics. The reassembler accepts bounded out-of-order segments within `tp_reassembly_timeout_ms` and delivers only complete messages, reducing spurious whole-message drops under jitter.

### 2. SD Peer Admission Cap and Protective Silence (`PRS_SOMEIPSD_00126` et al.)
- **Standard**: Expects providers to reply ACK or NACK to every valid Subscribe.
- **someipx**: Each domain enforces a fixed cap on tracked SD logical peers (default 1,024) to prevent memory exhaustion under floods. Within capacity, every Subscribe gets ACK/NACK; beyond capacity, unknown peers receive protective silence (no allocation, no NACK) and increment `peer_capacity_drops` so admitted traffic stays protected.

### 3. No Automatic Load-Balancing Election (`PRS_SOMEIPSD_00711–00713`)
- **Standard**: Load Balancing Options allow weight-based dynamic instance selection.
- **someipx**: Automotive topologies are declared explicitly via configuration. Received Load Balancing Options are safely ignored under the standard Discardable option rule.

### 4. Default Domain Protocol Interoperability Mode
<a id="default-domain-protocol-interoperability"></a>

[Domain protocol configuration](user/configuration.md#domain-protocol-interoperability-options) exposes two switches defaulting to TC8 interoperability:
- `find_without_unicast_flag`: defaults to `"multicast_reply"` (multicast Offer reply to Find with `U=0`); set `"ignore"` for strict R24-11 `PRS_SOMEIPSD_00843`.
- `someip_receive_return_code`: defaults to `"low_6_bits"` (mask top 2 bits on non-SD return codes); set `"full_byte"` for strict R24-11 `PRS_SOMEIP_00187`.

### 5. Strict Application Payload Decoding
Strings default to BOM and null termination (see ETS_044 and ETS_047 above for UTF-16 length/limit rules); disable only when both peers explicitly agree. Dynamic arrays exceeding configured `max_elements` are rejected whole rather than truncated (`PRS_SOMEIP_00919`); both peers must agree on limits.
