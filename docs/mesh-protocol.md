# Aegis Mesh Protocol — Layers 5–7 Specification

**Status:** Draft v1.3 (L5 `Channel`/`ChannelProtocol` & L6 `libs/proto/rpc/` core implemented; M5 discovery/retries/pooling & M6 relay next)  
**Scope:** Channel layer (L5), RPC runtime (`libs/proto/rpc/`, L6), and application contract model (`libs/proto/contracts/`, L7)  
**Related Specifications:**  
- [transport.md](./transport.md) — L4 multiplexed stream transport, byte flow control, and SPIFFE mTLS  
- [proto.md](./proto.md) — Current `libs/proto` implementation reference (including `libs/proto/rpc/`)  
- [capchain.md](./capchain.md) — Capability-chain authorization and proof-of-possession primitives  

> The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119.  
> Sections marked **[Δ code]** describe normative behavior not yet implemented in code (primarily M5–M6 features such as `Resolver`/`SessionPool`, automatic retries, `KEYED` idempotency store, and `aegis.route/v1` relay).

---

## Table of Contents

- [0. Executive Summary](#0-executive-summary)
- [1. Layer Model & Separation of Concerns](#1-layer-model--separation-of-concerns)
- [2. Naming, Namespaces & Identity](#2-naming-namespaces--identity)
- [3. Channel Modes & Lifecycle](#3-channel-modes--lifecycle)
- [4. ChannelHello (OPEN Payload)](#4-channelhello-open-payload)
- [5. Envelope Wire Format & Fragmentation](#5-envelope-wire-format--fragmentation)
- [6. Status Codes & Error Mapping](#6-status-codes--error-mapping)
- [7. Content Negotiation](#7-content-negotiation)
- [8. Schemas & Payload Validation](#8-schemas--payload-validation)
- [9. Message Credit (BIDI)](#9-message-credit-bidi)
- [10. Control Frames](#10-control-frames)
- [11. Idempotency](#11-idempotency)
- [12. Retries & NOT_EXECUTED](#12-retries--not_executed)
- [13. Deadlines, Cancellation & Context Propagation](#13-deadlines-cancellation--context-propagation)
- [14. Discovery & Endpoint Selection](#14-discovery--endpoint-selection)
- [15. Admission & Priority](#15-admission--priority)
- [16. RPC Contracts](#16-rpc-contracts)
- [17. Typed Call API](#17-typed-call-api)
- [18. Runtime (`MeshDispatcher` / `MeshClient`)](#18-runtime-meshdispatcher--meshclient)
- [19. Interceptors](#19-interceptors)
- [20. Core Protocols](#20-core-protocols)
- [21. Overlay Relay (M6, Design Reserved)](#21-overlay-relay-m6-design-reserved)
- [22. Protocol Limits](#22-protocol-limits)
- [23. Compatibility & CI Rules](#23-compatibility--ci-rules)
- [24. Build Order & Exit Criteria](#24-build-order--exit-criteria)
- [25. Architectural Decisions & Deferred Features](#25-architectural-decisions--deferred-features)

---

## 0. Executive Summary

Nodes communicate over an mTLS-authenticated, multiplexed L4 transport. Each logical conversation is a **channel**, opened with a **kind** (naming a versioned service) and a bounded **ChannelHello** (declaring method, mode, codec, deadline, and correlation metadata).

Inside a channel, every L4 transport chunk carries exactly one **envelope**: a typed, header-annotated, optionally fragmented unit. Each side of a channel ends its sending half with exactly one terminal envelope — either `END` or `ERROR` — followed immediately by a transport `FIN`.

Services are declared as explicit, pure-data **contracts** specifying kinds, methods, modes, schemas, and policy. Services, codecs, headers, and discovery are registered independently so nodes can add protocols, encodings, metadata fields, or replicas without coordinated releases. Unknown non-critical elements are ignored and preserved; unknown critical elements are rejected fail-closed. Every buffer is bounded, and every bound is declared in configuration.

---

## 1. Layer Model & Separation of Concerns

```
┌───────────────────────────────────────────────────────────────────────────┐
│ L7  Application   Services, agent logic, typed clients                    │
│                   ── depends only on contracts + typed calls              │
├───────────────────────────────────────────────────────────────────────────┤
│ L6  RPC Runtime   Contracts, handler dispatch, typed calls, codecs,       │
│                   schemas, interceptors, admission, retries, discovery    │
├───────────────────────────────────────────────────────────────────────────┤
│ L5  Channel       ChannelHello, modes, envelopes, fragmentation,          │
│                   terminals, deadlines, cancellation, credit, control     │
├───────────────────────────────────────────────────────────────────────────┤
│ L4  Transport     Sessions, streams, byte credit, MAC, SPIFFE mTLS        │
│                   (see docs/transport.md)                                 │
└───────────────────────────────────────────────────────────────────────────┘
```

### 1.1 Layering Invariants

1. **L5 operates exclusively on bytes.** L5 **MUST NOT** depend on codecs, schemas, or service contracts.
2. **L5 separates pure protocol state from async I/O.** `ChannelProtocol` is a sans-I/O state machine (no `asyncio`, locks, timers, or transport calls); `Channel` is the single-event-loop async adapter binding it to a `ByteStream`.
3. **L6 MUST NOT bypass L5 mode enforcement.** The typed call layer **MUST** only expose operations permitted by L5 for the active mode and role.
4. **L7 MUST NOT depend directly on L4 or L5 types.** Application code interacts solely through contracts and typed calls.

### 1.2 Component Boundaries

The following responsibilities are distinct. An implementation may surface them behind a unified facade, but **MUST NOT** conflate their semantics:

| Component | Mapping / Role | Layer / Scope |
|---|---|---|
| `ServiceCatalog` / `ServiceRegistry` | `kind → ServiceSpec` & `(kind, method, digest) → BoundMethod` | L6 (shared) |
| `HandlerTable` | `(kind, method) → bound handler` | L6 (server only) |
| `CodecRegistry` | `content_type → Codec` | L6 (shared) |
| `SchemaRegistry` | `schema_id → validator / adapter` | L6 (shared) |
| `HeaderRegistry` | `tag → HeaderSpec` (separate `HELLO` and `MESSAGE` registries) | L5 (shared) |
| `ChannelProtocol` | Pure sans-I/O state machine emitting `ProtocolEvent`s | L5 (shared) |
| `Channel` | Async `ByteStream` adapter (locks, deadlines, credit wait, teardown) | L5 (shared) |
| `ChannelPolicy` | Pluggable inbound envelope / outbound payload policy hook | L5 (shared) |
| `Resolver` | `(target, kind) → [Endpoint]` | L6 (client only) |
| `SessionPool` | `Endpoint → Session lease` | L6 (client only) |

### 1.3 L5 Concurrency & Reader Model

1. A `Channel` is safe for concurrent `asyncio` tasks on the **same event loop**; it is **not** thread-safe.
2. Outbound writes (all fragments of a message, control frames, credit grants, and terminal envelopes) are serialized by a write lock; inbound reads and reassembly are serialized by an independent receive lock.
3. **No background reader:** `Channel` does **not** spawn an internal read loop. Inbound `DATA`, `CREDIT`, `CONTROL`, `END`, and `ERROR` frames are processed strictly when callers invoke `recv_message()` / `recv()`. (In credit-controlled `BIDI` channels, see [§9](#9-message-credit-bidi) item 10.)

---

## 2. Naming, Namespaces & Identity

### 2.1 Identifier Grammar & Bounds

| Element | Grammar | Character Set & Length |
|---|---|---|
| **Kind** | `<namespace>(.<segment>)+/v<major>` (`major >= 1`) | ASCII `[a-z0-9._-]`, 1..64 bytes |
| **Method** | `<Verb>` or `<Noun>.<Verb>` | `[A-Za-z0-9_]`, 1..128 bytes |
| **Schema ID** | `<namespace>(.<segment>)+/v<major>` | Printable ASCII (no spaces), 1..128 bytes |
| **Content Type** | Media type (e.g. `application/cbor`) | Printable ASCII, 1..64 bytes |

### 2.2 Reserved Namespaces & Tag Ranges

- **Service & Schema Namespaces:** `aegis.*` kinds and schema IDs are reserved for core protocols. All other namespaces are unrestricted.
- **Core Tag Range (`0x0001–0x0FFF`):** Closed for both `ChannelHello` and envelope headers. Any unknown tag in this range **MUST** be rejected as `MALFORMED`.
- **Aegis Extension Range (`0x1000–0x10FF`):** Reserved for Aegis-defined extensions (such as routing and capability references; see [§21](#21-overlay-relay-m6-design-reserved)).
- **Application Extension Range (`0x1100–0xFFFF`):** Free for application-defined metadata.

### 2.3 Identity & Authorization

1. The authoritative principal is the **SPIFFE ID extracted from the mTLS handshake**. All authorization decisions **MUST** use this identity.
2. Any identity carried inside a message or header is strictly a hint and **MUST NOT** be treated as a credential.
3. Clients **MUST** verify that the TLS peer SPIFFE ID matches the `expected_peer_id` returned by discovery ([§14.3](#143-verification)).

---

## 3. Channel Modes & Lifecycle

### 3.1 Mode and Role Matrix

Every side sends **exactly one terminal envelope** (`END` or `ERROR`), followed immediately by transport `FIN`. Mode limits constrain only the count of **complete logical `DATA` messages** (not individual fragments and not terminals).

| Mode | Initiator `DATA` | Acceptor `DATA` | Semantics |
|---|---|---|---|
| `UNARY` | Exactly 1 | Exactly 1 | Single request, single response RPC |
| `CLIENT_STREAM` | 0..N | Exactly 1 | Client-streamed upload / batch ingest, single response |
| `SERVER_STREAM` | Exactly 1 | 0..N | Single request, server-streamed subscription / progress |
| `BIDI` | 0..N | 0..N | Independent bidirectional streams (agent dialogue, tool loop) |
| `DATAGRAM` | 0..N | **0** | Reliable, ordered one-way stream (not an unreliable datagram) |

**Quota Enforcement & Asymmetry:**
- **Local caller violation** (calling `send()` after spending the send quota, or in a 0-send role such as `DATAGRAM` acceptor): rejected locally **before** any wire I/O with `ProtocolError(FAILED_PRECONDITION)`. The error is **recoverable**; the channel remains open.
- **Inbound peer violation** (receiving a `DATA` envelope beyond the role's receive limit, including any `DATA` received by a `DATAGRAM` initiator): checked on the **first fragment** before buffering and rejected as `MALFORMED`, **hard-resetting** the channel without sending a terminal envelope.

### 3.2 Half-Close & Terminal Legality Rules

Send and receive halves close independently (`SendState`: `OPEN → ENDED | FAILED`; `RecvState`: `OPEN ↔ MID_MESSAGE → AWAIT_FIN → ENDED | FAILED`):

1. `END(OK)` is legal only when the transmitted `DATA` count satisfies the side's fixed mode limit (`limit is not None`):
   - `UNARY` (both sides), `CLIENT_STREAM` (acceptor), `SERVER_STREAM` (initiator): exactly `1` `DATA` message.
   - `DATAGRAM` (acceptor): exactly `0` `DATA` messages.
   - Attempting local `end(OK)` with `count != limit` raises `ProtocolError(FAILED_PRECONDITION)` locally without closing the channel. Receiving peer `END(OK)` with `count != limit` is `MALFORMED` (hard reset).
2. `ERROR(status != OK)` is legal **at any time**, including before any `DATA` is sent. `fail(Status.OK)` is rejected with `INVALID_ARGUMENT`.
3. `end()` is idempotent once the local send half is closed (re-raising any sticky terminal channel error). `fail()` returns silently if the local send half is already closed or failed, so it is safe inside cleanup paths.
4. `send(payload, end=True)` transmits all fragments followed by `END(OK)` + `FIN` under a single write-lock acquisition, validating the projected message count before writing.
5. **Post-Terminal FIN Requirement:** Every terminal envelope (`END` or `ERROR`) **MUST** be followed immediately by transport `FIN` within `terminal_fin_timeout`. Any frame arriving in `AWAIT_FIN` is `MALFORMED` (hard reset). Missing `FIN` after `terminal_fin_timeout` aborts the channel with `DEADLINE_EXCEEDED` (hard reset). Transport `FIN` arriving without a preceding terminal envelope is `MALFORMED` (hard reset).
6. **Half-Close Independence:** Receiving peer `END(OK)` + `FIN` closes only the local receive half (`recv_message()` returns `None` idempotently; `recv()` returns `EOF`); the local send half stays open.
7. **Response Completion Rule [Δ code]:** In `UNARY`, `CLIENT_STREAM`, and `DATAGRAM`, the acceptor **MUST NOT** send `END(OK)` before receiving the initiator's `END(OK)`. The acceptor **MAY** send `ERROR` earlier. Enforced by the L6 runtime.
8. In `SERVER_STREAM` and `BIDI`, the acceptor **MAY** send its terminal before the initiator finishes. The initiator **MAY** continue sending within mode limits until it sends its own terminal.

### 3.3 Receiving `ERROR` and Hostile Input

1. **Peer `ERROR`:**
   - Upon decoding an `ERROR` envelope (before `FIN`), the local send side is immediately **halted**: subsequent `DATA`, `CONTROL`, `CREDIT`, and `END(OK)` calls fail with `FAILED_PRECONDITION`. Only an `ERROR` terminal may follow.
   - Upon receiving the accompanying transport `FIN`, the channel records a sticky `RemoteError` and raises it from `recv_message()`.
   - If the local send half is still `OPEN` **and** no multi-fragment `DATA` message is partly on the wire ([§5.6](#56-fragmentation--reassembly)), L5 initiates an asynchronous graceful close sending `ERROR(CANCELLED)` (with fixed message `"cancelled"`, never echoing local/peer detail) + `FIN`. Otherwise (e.g. mid-fragment send or timer expiry), L5 hard-resets the L4 stream.
2. **Hostile / Malformed Inbound Input:**
   - Any protocol violation (`MALFORMED`, control-plane flood, or unexpected inbound processing failure) **MUST** hard-reset the L4 stream immediately **without** emitting any terminal envelope.
3. **Sticky Terminal Errors:**
   - The first terminal error wins and is stored permanently; every subsequent operation re-raises it.

### 3.4 `DATAGRAM` Lifecycle

- The initiator sends `0..N` `DATA` messages followed by `END(OK)`.
- The initiator's receive half remains `OPEN` (terminal-only) despite `recv_limit == 0`: it accepts no `DATA` (hostile `DATA` → `MALFORMED`) and waits only to consume the acceptor's terminal + `FIN`.
- The acceptor never sends `DATA` (`send_limit == 0`). After consuming the initiator's terminal, it sends `END(OK)` (legal at `0/0` sends) or `ERROR` at any time to reject the stream.
- *"Fire-and-forget"* means the caller does not wait for a reply payload. The runtime **SHOULD** still read the acceptor's terminal, bounded by `terminal_fin_timeout`, for clean closure. If the caller explicitly opts out of waiting (`wait=False`), the runtime **MAY** reset the stream after sending `END(OK)`, in which case delivery is not confirmed.

---

## 4. ChannelHello (OPEN Payload)

`ChannelHello` is the TLV payload carried in the L4 `OPEN` frame. It is bounded to `MAX_HELLO_BYTES` (**3584 bytes**) and at most **32 fields**.

### 4.1 Fields

| Tag | Name | Type / Bounds | Critical | Required | Notes |
|---|---|---|---|---|---|
| `0x0001` | `MODE` | `u8` | Yes | Yes | One of `Mode` ([§3.1](#31-mode-and-role-matrix)) |
| `0x0002` | `CONTENT_TYPE` | ASCII 1..64 | Yes | Yes | Channel codec ([§7](#7-content-negotiation)) |
| `0x0003` | `METHOD` | ASCII 1..128 | Yes | **Yes (all modes)** | Required for every mode, including `DATAGRAM` |
| `0x0004` | `DEADLINE_MS` | `u32` | No | No | Relative deadline; `0` or absent = none |
| `0x0005` | `CORRELATION_ID` | 16 bytes | No | No | Cross-hop correlation identifier |
| `0x0006` | `TRACE_PARENT` | ASCII 1..64 | No | No | W3C `traceparent` |
| `0x0007` | `IDEMPOTENCY_KEY` | 1..32 bytes | No | No | Required for `KEYED` methods ([§11](#11-idempotency)) |
| `0x0008` | `ACCEPT_TYPES` | ASCII CSV 1..256 | No | No | Advisory only ([§7](#7-content-negotiation)); items must not contain `,` |
| `0x0009` | `SCHEMA_ID` | ASCII 1..128 | No | No | Default request schema ([§8](#8-schemas--payload-validation)) |
| `0x000A` | `PRIORITY` | `u8` (0..7) | No | No | Higher = more urgent; `0` is default |
| `0x000B` | `INITIAL_CREDIT` | `u32` (`1..2^31-1`) | No | No | `BIDI` only (`MALFORMED` in any other mode; [§9](#9-message-credit-bidi)) |
| `0x1000+` | *extensions* | — | Per TLV | No | See [§2.2](#22-reserved-namespaces--tag-ranges) |

### 4.2 Canonical Encoding Rules

1. Tags **MUST** be emitted in strictly ascending order with no duplicates.
2. Encoding is canonical: a decoder **MUST** reject any hello that does not re-encode byte-for-byte identically to its input.
3. Unknown **critical** extension: reject with `UNIMPLEMENTED`.
4. Unknown **non-critical** extension: accept and preserve in `hello.extensions` for interceptors.
5. Canonical hello bytes serve as the input for credential binding (`CredentialFactory`), audit hashing, and idempotency fingerprinting.

### 4.3 Acceptor Behavior on Invalid Hello & Open-Time Authentication

1. **Invalid Hello:** If `ChannelHello` fails decoding, `accept_channel()` **MUST** reset the L4 stream with reason `bad_hello`. No envelope is sent because no channel was established.
2. **Open-Time Authentication (Fail-Closed):** When an `authenticator` is supplied to `accept_channel()`, authentication runs **before** any `Channel` object is returned:
   - On rejection, the acceptor maps non-`ProtocolError` exceptions to `UNAUTHENTICATED`, attempts a best-effort `ERROR(status, detail)` + `FIN` (bounded to `1.0 s`), resets the stream with reason `unauthenticated`, and re-raises.
   - On task cancellation during authentication, the acceptor resets the stream with reason `cancelled` and re-raises.

---

## 5. Envelope Wire Format & Fragmentation

### 5.1 Binary Layout

Exactly one envelope is carried per L4 transport chunk, bounded to `MAX_ENVELOPE_BYTES` (**60 KiB**) and further capped by `stream.max_send_chunk` (if advertised; streams advertising `< PREFIX_LEN + 64` bytes are rejected with `RESOURCE_EXHAUSTED`). Each envelope begins with a 6-byte big-endian prefix (`>BBHH`), followed by `hlen` bytes of TLV headers, followed by the payload:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    ver = 1    |     type      |             flags             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|             hlen              |     headers (TLV, hlen B)     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|                              ...                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            payload                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 5.2 Envelope Types

| Type | Value | Payload | Allowed Flags | Header Scope |
|---|---|---|---|---|
| `DATA` | `1` | Yes | `FRAG_MORE`, `CRITICAL` | `MESSAGE` |
| `END` | `2` | No | `CRITICAL` | `TRAILER` |
| `ERROR` | `3` | No | `CRITICAL` | `TRAILER` |
| `CONTROL` | `4` | No | `CRITICAL` | `CONTROL` |
| `CREDIT` | `5` | No | `CRITICAL` | `CONTROL` |

### 5.3 Envelope Flags

| Flag | Bitmask | Semantics |
|---|---|---|
| `FRAG_MORE` | `0x0001` | More fragments of this logical message follow |
| `COMPRESSED` | `0x0002` | Reserved; **MUST** be rejected in v1 with `UNIMPLEMENTED` |
| `CRITICAL` | `0x0004` | **Every** header in this envelope must be understood ([§5.5](#55-criticality)) |

Any other bit set in `flags` is `MALFORMED`.

### 5.4 Core Message Headers

| Tag | Name | Value Constraints | Critical | Allowed On | Notes |
|---|---|---|---|---|---|
| `0x0001` | `STATUS` | `u16` | Must | `END`, `ERROR` | Required on both |
| `0x0002` | `MESSAGE` | Printable ASCII 1..256 | — | `END`, `ERROR` | Human-readable summary |
| `0x0003` | `SCHEMA_ID` | ASCII 1..128 | — | `DATA` | Per-message schema override |
| `0x0004` | `CONTENT_CODING` | — | — | — | **Reserved** |
| `0x0005` | `SEQ` | `u64` | — | `DATA` | Application sequence number |
| `0x0006` | `RETRY_AFTER_MS` | `u32 >= 1` | — | `ERROR` | Minimum backoff hint |
| `0x0007` | `DETAIL` | 1..1024 bytes | — | `ERROR` | Encoded with channel codec |
| `0x0008` | `E2E_SEALED` | — | — | — | **Reserved** (v2 / post-M6) |
| `0x0009` | `CONTENT_TYPE` | ASCII 1..64 | — | `DATA` | **MUST** equal channel codec in v1 ([§7](#7-content-negotiation)) |
| `0x000A` | `CREDIT` | `u32` (`1..2^31-1`) | Must | `CREDIT` | Message credit increment |
| `0x000B` | `CREDENTIAL_TOKEN` | 1..8192 bytes | Must | `CONTROL` | Credential rotation token |
| `0x000C` | `CREDENTIAL_POP` | 1..1024 bytes | Must | `CONTROL` | Proof-of-possession |
| `0x000D` | `CONTROL_SEQ` | `u64 >= 1` | Must | `CONTROL` | Strictly consecutive (`+1`, starting at `1`) per sender |
| `0x000E` | `DRAIN` | ASCII 0..256 | Must | `CONTROL` | Channel-scoped drain signal |
| `0x000F` | `NOT_EXECUTED` | 0 bytes | — | `ERROR` | Supported in L5 wire format; L6 runtime auto-attachment in [§12.2](#122-not_executed-δ-code) |

Application trailers use tags `0x1000+` and are permitted on both `END` and `ERROR`.

### 5.5 Criticality

Two independent criticality mechanisms exist:

- **Per-TLV critical bit:** The standard mechanism; only that specific header must be understood.
- **Envelope `CRITICAL` flag:** Treats the entire header set as atomic; all headers in the envelope must be understood. Senders **SHOULD** prefer per-TLV criticality and reserve the envelope flag for interdependent headers.

Receiver disposition rules:

| Condition | Result |
|---|---|
| Unknown tag in core range (`0x0001–0x0FFF`) | `MALFORMED` |
| Unknown app tag, non-critical, envelope not `CRITICAL` | Ignored and preserved |
| Unknown app tag with TLV critical bit set | `UNIMPLEMENTED` |
| Unknown app tag in an envelope with `CRITICAL` flag set | `UNIMPLEMENTED` |
| Known tag with wrong scope, context, length, or criticality | `MALFORMED` |

### 5.6 Fragmentation & Reassembly

```
logical message = DATA(FRAG_MORE) × n,  DATA(no FRAG_MORE)
```

1. Headers are carried on the **first** fragment only; all subsequent fragments **MUST** have `hlen == 0`.
2. `CONTROL`, `CREDIT`, `END`, or `ERROR` arriving mid-message is `MALFORMED`.
3. **Outbound Mid-Message Safety:** Senders **MUST NOT** emit a terminal envelope while a multi-fragment `DATA` message is only partly on the wire; if transmission is aborted or cancelled mid-message, the sender **MUST** hard-reset the L4 stream instead of sending `ERROR`. (A concurrent contender that fails while waiting for the write lock has not started writing and **MUST NOT** abort an active multi-fragment send.)
4. Accumulated message bytes **MUST NOT** exceed `max_message_bytes` (default 4 MiB, hard cap 64 MiB); exceeding this is `RESOURCE_EXHAUSTED`.
5. Fragment count **MUST NOT** exceed `max_fragments` (default 1024).
6. An incomplete message at terminal arrival or transport `FIN` is `MALFORMED`.
7. The logical message's header set is the first fragment's header set (exposed as `Message.headers`).

---

## 6. Status Codes & Error Mapping

### 6.1 Canonical Registry

Status codes are **append-only** — never renumbered or reused. Removed codes remain reserved. New failure semantics **SHOULD** be expressed in `DETAIL`, not as new top-level codes.

| Code | Name | Retry Class | Typical Emitter |
|---|---|---|---|
| `0` | `OK` | — | Both |
| `1` | `CANCELLED` | Never | Both |
| `2` | `INVALID_ARGUMENT` | Never | Handler / L5 validation |
| `3` | `DEADLINE_EXCEEDED` | Never (budget spent) | Runtime / L5 |
| `4` | `NOT_FOUND` | Never | Runtime / Handler |
| `5` | `ALREADY_EXISTS` | Never | Handler |
| `6` | `PERMISSION_DENIED` | Never | Authz |
| `7` | `RESOURCE_EXHAUSTED` | Retryable | Admission / Limits |
| `8` | `FAILED_PRECONDITION` | Never | Handler / Runtime / L5 |
| `9` | `ABORTED` | Retryable | Handler / Idempotency |
| `10` | `OUT_OF_RANGE` | Never | Handler |
| `11` | `UNIMPLEMENTED` | Never | Runtime |
| `12` | `INTERNAL` | Idempotent-only | Any |
| `13` | `UNAVAILABLE` | Retryable | Runtime / Transport |
| `14` | `DATA_LOSS` | Idempotent-only | Any |
| `15` | `UNAUTHENTICATED` | Never | Authn |
| `16` | `UNSUPPORTED_MEDIA` | Never (renegotiate) | Runtime |
| `17` | `MALFORMED` | Never | L5 |
| `18` | `POLICY_DENIED` | Never | Policy |

### 6.2 Unknown Status Codes

A receiver encountering an unregistered numeric status value:

1. **MUST NOT** treat the terminal as `MALFORMED`.
2. **MUST** map its semantics to `INTERNAL`.
3. **MUST** preserve the raw numeric value for diagnostics (`Terminal.raw_status` / `RemoteError.raw_status`).

### 6.3 Local Failure Mapping

| Local Failure | Mapped Status | Scope |
|---|---|---|
| Transport or session lost | `UNAVAILABLE` | Terminal (hard reset) |
| L4 stream reset by peer | `CANCELLED` (or mapped `StreamError.status`) | Terminal |
| L4 byte-credit violation | `RESOURCE_EXHAUSTED` | Terminal |
| Channel deadline expired | `DEADLINE_EXCEEDED` | Terminal (graceful unless mid-write) |
| Post-terminal FIN timeout | `DEADLINE_EXCEEDED` | Terminal (hard reset) |
| Consecutive `CONTROL`/`CREDIT` flood (`> max_consecutive_control`) | `RESOURCE_EXHAUSTED` | Terminal (hard reset) |
| Inbound quota / zero-credit / framing violation | `MALFORMED` | Terminal (hard reset) |
| Local send quota exceeded, unmet `END(OK)` quota, send after close/peer `ERROR` | `FAILED_PRECONDITION` | Recoverable (pre-write) |
| Codec decode failure (server, request) | `INVALID_ARGUMENT` | L6 |
| Codec decode failure (client, response) | `INTERNAL` (local); channel cancelled | L6 |
| Schema validation failure (request) | `INVALID_ARGUMENT` | L6 |
| Unhandled handler exception | `INTERNAL` (exception class name only; never include stack trace) | L6 |

> **Implementation Note:** Because `StreamError` subclasses `TimeoutError`, status-bearing exceptions (`StreamError`, `ChannelError`) **MUST** always be classified by `.status`, never by `isinstance(exc, TimeoutError)`.

---

## 7. Content Negotiation

v1 uses **symmetric negotiation**: a single codec applies to both directions of the channel.

1. `hello.CONTENT_TYPE` specifies the channel codec for requests, responses, and `DETAIL`.
2. If unsupported, the acceptor responds with `ERROR(UNSUPPORTED_MEDIA)` + `NOT_EXECUTED` before invoking the handler. `DETAIL` **SHOULD** contain the supported content types as a CBOR array of strings.
3. `ACCEPT_TYPES` is **advisory** in v1. Acceptors **MUST NOT** use it to select a different response codec; clients **MAY** use advertised lists from `Describe` or `DETAIL` to retry with a supported codec.
4. A per-message `CONTENT_TYPE` header, if present, **MUST** equal the channel codec; any mismatch is `UNSUPPORTED_MEDIA`. **[Δ code]**

> **Future (v2):** Asymmetric codecs would allow the acceptor to select a response codec from `ACCEPT_TYPES` and declare it in the first response's `CONTENT_TYPE`.

---

## 8. Schemas & Payload Validation

### 8.1 Identity & Evolution

- A schema ID names a payload shape: `<namespace>.<name>/v<major>`.
- Within a major version, changes **MUST** be backward compatible (additive fields only; receivers **MUST** ignore unknown fields).
- Breaking changes require a new major version.

### 8.2 Method Declaration & Selection

Each method declares:
- `request_schemas`: set of accepted schema IDs (empty set = schemaless / opaque payload).
- `response_schema`: single schema ID emitted by the server.

Selection and validation rules:
1. If `hello.SCHEMA_ID` is present, it **MUST** belong to `request_schemas`; otherwise reject with `ERROR(UNSUPPORTED_MEDIA)` + `NOT_EXECUTED`.
2. A per-message `SCHEMA_ID` overrides `hello.SCHEMA_ID` for that message only and is subject to the same membership check.
3. If neither is set and `request_schemas` contains exactly one entry, that schema is selected.
4. Servers **SHOULD** tag the first response message with `SCHEMA_ID = response_schema`.
5. `SchemaRegistry` validates `(schema_id, content_type)`; request validation failures return `INVALID_ARGUMENT`.

> **Rule:** Python types (dataclasses, Pydantic models) are local adapters bound to schema IDs — never wire contracts. Python class names **MUST NOT** appear in the service catalog.

---

## 9. Message Credit (BIDI)

Byte-level flow control is handled by L4. Message credit provides optional application-level backpressure when individual messages trigger expensive work.

1. **Enablement:** Enabled only when `hello.INITIAL_CREDIT > 0`. Valid only in `BIDI`; presence in any other mode is `MALFORMED`. Receiving a `CREDIT` envelope on a channel without `INITIAL_CREDIT` is `MALFORMED`.
2. **Initial Window:** `INITIAL_CREDIT` sets the initial message window in **both** directions (`send_credit` and `recv_credit`).
3. **Consumption & Reservation:** Each logical message consumes `1` credit:
   - *Outbound:* `send()` reserves `1` credit **before** acquiring the write lock. If the call fails before any fragment is written (e.g., lock-wait timeout, cancellation, or pre-write validation), the reserved credit is **refunded** and waiters are woken.
   - *Inbound:* credit (`recv_credit > 0`) is checked on the **first fragment** before buffering and decremented by `1` when the complete message is committed.
4. **Replenishment:** Receivers grant credit via `channel.grant_credit(n)` (`1 <= n <= 2^31 - 1`). Credit accumulates:
   - Inbound grant overflowing `MAX_CREDIT` (`2^31 - 1`) is `MALFORMED` (hard reset).
   - Local `grant_credit(n)` overflowing `MAX_CREDIT` raises `RESOURCE_EXHAUSTED` locally.
   - Local `grant_credit(n)` commits `recv_credit` **before** writing the `CREDIT` frame so a fast peer's immediate `DATA` reply cannot race ahead of local accounting (rolled back on recoverable pre-write failure).
5. **Violation:** Receiving `DATA` with zero remaining `recv_credit` is `MALFORMED`, hard-resetting the channel.
6. **Placement:** `CREDIT` is permitted only between complete messages (`RecvState.OPEN`), never mid-fragment (`MALFORMED`).
7. **Half-Close Release:** Receiving the peer's **`END`** envelope (entering `AWAIT_FIN` or `ENDED`) releases message credit for the local send direction and wakes all blocked senders; the local send half remains open (L4 byte flow control still applies). Receiving the peer's **`ERROR`** envelope does **NOT** release credit — it **halts** local sending (`FAILED_PRECONDITION`).
8. **Delivery:** `CREDIT` envelopes are consumed internally by L5 and **MUST NOT** be surfaced by `recv_message()`.
9. **Blocking & Timeouts:** Outbound `send()` at zero credit blocks until credit is granted, credit is released by peer `END`, the channel terminates, or the effective deadline expires. A **caller timeout** or **task cancellation** while waiting for credit is **recoverable**.
10. **Reader-Driven Processing:** Because `Channel` has no background reader ([§1.3](#13-l5-concurrency--reader-model)), inbound `CREDIT` frames are processed only while a task calls `recv_message()` / `recv()`. L6 and application code sending on credit-controlled `BIDI` channels **MUST** maintain a concurrent reader to avoid zero-credit deadlock.
11. **Flood Protection:** `CREDIT` counts toward the `max_consecutive_control` consecutive control-plane limit ([§10](#10-control-frames) item 6).

---

## 10. Control Frames

`CONTROL` envelopes carry channel-scoped out-of-band signals:

1. **Sequencing:** `CONTROL_SEQ`, when present, **MUST** be strictly consecutive (`+1`, starting at `1`) per sender. Any gap, replay, or out-of-order value is `MALFORMED`.
   - Unsequenced control frames (e.g., advisory `DRAIN`) are sent with `channel.send_control(headers=...)` or `channel.drain(reason=...)`. Callers **MUST NOT** place `CONTROL_SEQ` or credential headers in `send_control()`.
   - Sequenced credential refreshes use `channel.refresh_credentials(token, pop=...)`, which allocates and commits `CONTROL_SEQ` under the write lock.
2. **Credential Rotation:** Carries non-empty `CREDENTIAL_TOKEN` (`bytes`), optional `CREDENTIAL_POP` (`bytes`), and **required** `CONTROL_SEQ` (missing `CONTROL_SEQ` is `MALFORMED`).
   - When an `authenticator` is configured, it is invoked asynchronously with `(updated_credentials, hello)`, bounded by `remaining_s()` (failing immediately with `DEADLINE_EXCEEDED` if `<= 0`) or `2 × terminal_fin_timeout` when no channel deadline is set.
   - A `ChannelError` raised by `authenticator` preserves its status; `TimeoutError` maps to `DEADLINE_EXCEEDED`; any other exception maps to `UNAUTHENTICATED`. Any failure hard-resets the channel.
   - Without an `authenticator`, the new token/pop/seq are recorded on `channel.credentials` with `claims = None` (never treated as verified).
3. **Drain:** `DRAIN` is advisory (*"no new work on this channel; finish in-flight work"*); it does **not** close either half. Inbound `DRAIN` updates `channel.peer_draining = True` and `channel.peer_drain_reason`. (Session-level draining is L4; node-level draining is L6.)
4. **Placement:** Allowed only between complete messages (`RecvState.OPEN`) while the sender's send half is open and not halted by peer `ERROR`.
5. **Delivery & Error Handling:** `CONTROL` frames are consumed internally by `recv_message()` (never returned as messages) and surfaced via the optional **`on_control` callback** (`ControlHandler`, sync or async) configured on the `Channel`:
   - If `on_control` raises a `ChannelError`, the channel aborts preserving its status; any other exception aborts with `INTERNAL`.
   - Task cancellation during credential verification or `on_control` terminates the channel with `CANCELLED` (the frame was already consumed and cannot be silently skipped).
6. **Flood Protection:** Receiving more than `max_consecutive_control` consecutive `CONTROL` / `CREDIT` envelopes without an intervening `DATA`, `END`, or `ERROR` aborts the channel with `RESOURCE_EXHAUSTED`. The streak lives on `ChannelProtocol` so recoverable caller timeouts do not reset it.

---

## 11. Idempotency

### 11.1 Method Policy

Each method declares one idempotency policy:

| Policy | Meaning | `IDEMPOTENCY_KEY` Required |
|---|---|---|
| `NONE` | Re-execution may cause duplicate side effects | No |
| `IDEMPOTENT` | Re-execution is inherently safe (reads, set-to-value writes) | No |
| `KEYED` | Server deduplicates via `IDEMPOTENCY_KEY` | Yes (missing key → `INVALID_ARGUMENT`) |

### 11.2 `KEYED` Semantics

`KEYED` is permitted only for `UNARY` and `CLIENT_STREAM`. (`SERVER_STREAM` and `BIDI` allow only `NONE` or `IDEMPOTENT`; streaming responses are never replayed.)

- **Scope:** `(peer SPIFFE ID, kind, method, key)`
- **Fingerprint:** SHA-256 over canonical request payload bytes (concatenated in order for `CLIENT_STREAM`)
- **Retention:** At least `idempotency_ttl_s` (default 24 hours; advertised in `Describe` limits)

| Request State | Server Behavior |
|---|---|
| New key | Execute and store outcome |
| Same key, same fingerprint, completed | Replay stored response and terminal (including trailers) |
| Same key, same fingerprint, in progress | `ERROR(ABORTED)` with `RETRY_AFTER_MS` |
| Same key, different fingerprint | `ERROR(FAILED_PRECONDITION)`, message `idempotency key reused` |
| Execution ended with a retryable status | Outcome is **not** stored |

---

## 12. Retries & `NOT_EXECUTED`

### 12.1 Automatic Retry Eligibility

A client runtime **MAY** retry automatically only when **all** of the following hold:

1. Time remains within the **original** call deadline (retries never extend deadlines).
2. The mode is `UNARY`, or `CLIENT_STREAM` with a replayable buffer source.
3. **No response `DATA` has been received.**
4. At least one of:
   - **(a)** Failure occurred before channel open (resolve, dial, or `OPEN` failure).
   - **(b)** Terminal carries `NOT_EXECUTED`.
   - **(c)** Status is `UNAVAILABLE`, `RESOURCE_EXHAUSTED`, or `ABORTED`, and policy is `IDEMPOTENT` (or `KEYED` reusing the same key).
   - **(d)** Status is `INTERNAL` or `DATA_LOSS`, and policy is `IDEMPOTENT` or `KEYED`.

`BIDI` and `SERVER_STREAM` are **never** retried automatically.

### 12.2 `NOT_EXECUTED` **[Δ code]**

The `NOT_EXECUTED` trailer (`0x000F`, 0 bytes, `ERROR` only — wire support present in L5) asserts that the handler was never invoked and no request `DATA` was processed.

The L6 runtime **MUST** set `NOT_EXECUTED` on every pre-dispatch rejection:
- Unknown kind or method
- Mode mismatch
- Unsupported media type or schema
- Admission rejection or node draining
- Authentication, authorization, or quota rejection in pre-handler interceptors

Handlers **MUST NOT** set `NOT_EXECUTED`.

### 12.3 Backoff

- Default: exponential backoff with full jitter (base `50 ms`, cap `2 s`, max `3` attempts).
- `RETRY_AFTER_MS`, if present, acts as a lower bound on the next delay.
- Retries **SHOULD** exclude the endpoint that just failed ([§14.4](#144-endpoint-selection)).

---

## 13. Deadlines, Cancellation & Context Propagation

### 13.1 Deadlines

1. `DEADLINE_MS` is relative; the acceptor computes its absolute monotonic deadline upon receiving `OPEN`. Explicit `deadline_at` values **MUST** be finite numbers (not `bool`, `NaN`, or `±inf`).
2. Every operation arbitrates the earliest of up to three clocks, with tie-breaking priority:
   `CHANNEL (0) < FIN (1) < CALLER (2)`.
   The caller `timeout=` covers the full operation, including lock acquisition and credit waits.
3. **Channel deadline expiration:** Terminates the channel with sticky `DEADLINE_EXCEEDED`:
   - Outside an active write: initiates graceful `ERROR(DEADLINE_EXCEEDED)` + `FIN` (budgeted by `terminal_fin_timeout`, not the spent channel deadline), falling back to hard reset.
   - During an active `stream.send()`: hard-resets immediately (bytes may already be on the wire).
4. **Caller timeout disposition (§13.1.4):**

| Phase when caller `timeout=` expires | Disposition | Channel state |
|---|---|---|
| Waiting on `_write_lock` or `_recv_lock` | **Recoverable** (`DEADLINE_EXCEEDED`; reserved credit refunded) | Remains open |
| Waiting for outbound message credit | **Recoverable** (`DEADLINE_EXCEEDED`) | Remains open |
| Waiting in `stream.recv()` | **Recoverable** (`DEADLINE_EXCEEDED`) | Remains open |
| Active `stream.send()` I/O | **Terminal** (`DEADLINE_EXCEEDED`; hard reset, fail closed) | Failed |

### 13.2 Cancellation & Teardown

| Kind | Mechanism | Peer Observation |
|---|---|---|
| **Graceful** (`cancel(reason, graceful=True)`) | Background task sends `ERROR(CANCELLED)` (fixed text `"cancelled"`) + `FIN`, discards raw inbound frames until peer `FIN` within `terminal_fin_timeout`, else hard-resets | `RemoteError(CANCELLED)` |
| **Hard** (`cancel(reason)`) | Immediate L4 stream reset (`reason[:64]`) | `CANCELLED` (or mapped reset status) |

1. **Graceful Teardown Rules:**
   - Graceful close runs only when `send_side` is `OPEN` and no multi-fragment `DATA` message is partly on the wire ([§5.6](#56-fragmentation--reassembly)).
   - The terminal error is recorded **immediately** (sticky), while `send_closed` / `recv_closed` finalize when the background closer finishes. Callers awaiting transport closure call `await channel.wait_closed()` (shielded so cancelling one waiter does not cancel teardown).
   - `aclose()` sends `END(OK)` if the send half is open and drains inbound frames until `FIN` within `terminal_fin_timeout`, falling back to `cancel("closed")`.
   - `async with channel:` calls `aclose()` on normal exit and `cancel("aborted")` on exception.
2. **Task Cancellation (`asyncio.CancelledError`) — Fail-Closed Contract:**
   - While waiting for `_write_lock`, `_recv_lock`, or outbound message credit: **recoverable** (reserved credit refunded).
   - During active `stream.send()`, active `stream.recv()`, or `CONTROL` handling: **terminal** (hard reset, sticky `CANCELLED`).
   - Callers needing recoverable receive timeouts **MUST** pass `timeout=...` to `recv_message()` / `recv()` rather than wrapping the call in `asyncio.wait_for()` or `asyncio.timeout()`.
3. Server channel termination **MUST** cancel the L6 handler task. Simultaneous mutual cancellation resolves cleanly to `CANCELLED` on both sides.

### 13.3 Outbound Context Propagation

When a handler initiates outbound calls, the runtime **MUST** propagate automatically:

| Field | Propagation Rule |
|---|---|
| **Deadline** | `min(requested, parent_remaining - propagation_margin)` (default margin `50 ms`; if `<= 0`, fail locally with `DEADLINE_EXCEEDED`) |
| `traceparent` | Same trace ID, new span ID |
| `correlation_id` | Inherited unchanged |
| `priority` | Inherited unless explicitly overridden |
| `idempotency_key` | **Never** inherited |

---

## 14. Discovery & Endpoint Selection

### 14.1 Types

```python
@dataclass(frozen=True)
class Endpoint:
    address: str                      # e.g., "tcp://10.0.4.12:9001"
    expected_peer_id: str             # SPIFFE ID the TLS peer MUST present
    kinds: frozenset[str]             # kinds served (empty = unknown)
    zone: str = ""
    weight: int = 1
    metadata: Mapping[str, str] = {}

class Resolver(Protocol):
    async def resolve(self, target: str, *, kind: str) -> Sequence[Endpoint]: ...
```

### 14.2 Resolver Requirements

1. Resolvers return candidates only; they **MUST NOT** perform authorization.
2. Caching resolvers **MUST** bound freshness with `ttl_s` (default `5 s`).
3. Caching resolvers **SHOULD** serve stale entries up to `stale_s` (default `60 s`) on upstream failure.
4. Caching resolvers **SHOULD** coalesce concurrent lookups per key (singleflight).
5. Empty resolution yields `UNAVAILABLE` with an error message naming `target` and `kind`.

### 14.3 Verification

1. **TLS Identity:** After handshake, the client **MUST** verify `peer_spiffe_id == endpoint.expected_peer_id`. On mismatch, close the session, report `UNAUTHENTICATED`, and mark the endpoint suspect.
2. **Local Policy:** The client **MUST** verify via local policy that the peer SPIFFE ID is authorized to serve `kind`.
3. **Catalog Check:** The client **SHOULD** invoke `sys.mesh.discovery/v1.discovery.describe` once per new session to verify kind/mode compatibility and cache features/limits; mismatches evict the endpoint for that kind with `UNIMPLEMENTED`.

### 14.4 Endpoint Selection

1. **Filter:** Exclude endpoints not serving `kind`, with open circuit breakers, or in the retry exclude set.
2. **Locality:** Prefer same-zone endpoints; fall back to all remaining endpoints if none exist.
3. **Load Balance:** Default is power-of-two-choices on in-flight call count.
4. **Breaker Semantics:** Availability checks **MUST NOT** mutate breaker state; only the selected endpoint acquires a probe permit.

---

## 15. Admission & Priority

1. Nodes enforce `max_concurrent_calls` via `AdmissionController`. Calls to `sys.mesh.health/v1` and `sys.mesh.control/v1` use `Plane.CORE` (`max_concurrent=16` by default) and are never starved by `Plane.RPC` user traffic.
2. Admission **MUST** be atomic (check-and-acquire in one step).
3. On capacity exhaustion:
   - If `queue_limit == 0` (default): reject immediately with `ERROR(RESOURCE_EXHAUSTED)` + `NOT_EXECUTED` + `RETRY_AFTER_MS`.
   - If queued: wait at most `min(queue_timeout_s, channel_remaining)`, ordered by `PRIORITY` descending, then FIFO.
4. While draining, new calls are rejected with `ERROR(UNAVAILABLE)` + `NOT_EXECUTED`; in-flight calls may complete within `drain_timeout_s`.

---

## 16. RPC Contracts

### 16.1 Specification Objects (`libs/proto/contracts/contract.py`)

```python
class Idempotency(IntEnum):
    NONE = 1
    IDEMPOTENT = 2
    KEYED = 3

@dataclass(frozen=True, slots=True)
class MethodSpec:
    method: str
    mode: Mode
    content_type: str
    request_schema: str
    request_schema_digest: bytes
    response_schema: str
    response_schema_digest: bytes
    auth: AuthSpec
    effect: EffectKind
    idempotency: Idempotency
    max_request_bytes: int
    max_response_bytes: int
    max_deadline_ms: int
    required_scopes: tuple[str, ...] = ()
    initial_credit: int = 0

@dataclass(frozen=True, slots=True)
class ServiceSpec:
    kind: str
    methods: Mapping[str, MethodSpec]
```

Contracts (`MethodContract`, `MethodSpec`, `ServiceSpec`, `AuthSpec`) are **pure data** with no handler references and **MUST** be importable by clients without pulling in server implementations.

### 16.2 Declaration & Boot-Time Validation (`libs/proto/rpc/service.py`, `registry.py`)

Services declare contracts via `@service(kind)` and mode-specific method decorators (`@unary`, `@client_stream`, `@server_stream`, `@bidi`, `@datagram`) bound to `MethodContract` instances, then register instances in `ServiceRegistry`:

```python
EXECUTE = MethodContract(
    method="Execute",
    mode=Mode.BIDI,
    request=ExecuteReq,
    response=ExecuteEvent,
    auth=AuthSpec.mtls(),
)

@service("aegis.worker/v1")
class WorkerService:
    @bidi(EXECUTE)
    async def execute(self, call: BidiServerCall[ExecuteReq, ExecuteEvent]) -> None: ...

catalog: ServiceCatalog = ServiceRegistry().add(WorkerService()).build()
```

Registration via `ServiceRegistry.add()` / `build()` **MUST** fail at boot (never at first RPC) if:
1. Decorator mode or call type annotation mismatches the `MethodContract`.
2. Method names or `(kind, method, digest)` keys collide within a service.
3. Any contract method lacks a callable bound handler.
4. A `kind` is registered more than once in a `ServiceRegistry`, or uses the reserved `sys.` prefix without `allow_reserved=True`.

### 16.3 Deterministic Catalog (`ServiceCatalog.catalog_bytes()`)

- `ServiceCatalog.catalog_bytes()` emits deterministic encoded `ServiceSpec` records (`encode_spec`), bounded to `max_catalog_bytes` (default `16 KiB`).
- Methods are sorted deterministically by `(kind, method, digest)`.
- Served via `sys.mesh.discovery/v1.discovery.describe` (`libs/proto/rpc/builtin.py`).

---

## 17. Typed Call API

### 17.1 Shape & Safety Invariants

- Ten public classes total: one client class and one server class per mode, composing a private shared core.
- Classes **MUST NOT** expose operations illegal for their mode and role (e.g., `DatagramClientCall` has no receive method; `DatagramServerCall` has no send method).

### 17.2 Server Call Classes

| Class | Methods |
|---|---|
| `UnaryServerCall[Req, Res]` | `request() → Req` (once), `respond(Res)` (once, sends `END`) |
| `ClientStreamServerCall[Req, Res]` | `requests() → AsyncIterator[Req]`, `respond(Res)` (once, after requests exhausted) |
| `ServerStreamServerCall[Req, Res]` | `request() → Req` (once), `send(Res)` (repeatable) |
| `BidiServerCall[Req, Res]` | `requests()`, `send(Res)`, `close_send(trailers=)` |
| `DatagramServerCall[Req]` | `events() → AsyncIterator[Req]` |

All server call classes also expose `fail(status, message, detail=, retry_after_ms=)`, `peer_id`, `remaining_s`, `hello`, `contract`, and `metadata`.

**Handler finalization on return:**

| Mode / State | Runtime Action |
|---|---|
| `UNARY` / `CLIENT_STREAM`, no response sent | `ERROR(INTERNAL, "handler produced no response")` |
| `UNARY` / `CLIENT_STREAM`, response sent | No-op (`END` already sent with response) |
| `SERVER_STREAM` / `BIDI`, send half open | `END(OK)` |
| `DATAGRAM` | Drain remaining events, then `END(OK)` |
| Any mode, handler raised | `ERROR(mapped status)` per [§6.3](#63-local-failure-mapping) |

### 17.3 Client Call Classes

| Class | Methods |
|---|---|
| `UnaryClientCall[Req, Res]` | `await call(req) → Res` |
| `ClientStreamClientCall[Req, Res]` | `send(Req)` (repeatable), `await finish() → Res` |
| `ServerStreamClientCall[Req, Res]` | `stream(req) → AsyncIterator[Res]` |
| `BidiClientCall[Req, Res]` | `send(Req)`, `responses()`, `close_send()` |
| `DatagramClientCall[Req]` | `send(Req)`, `await close(wait=True)` |

All client call classes also expose `cancel()`, `remaining_s`, and `trailers` (populated after consuming peer terminal). Client calls are async context managers: normal exit closes gracefully; exception exit cancels.

### 17.4 Application Errors (`libs/proto/rpc/errors.py`)

- Remote failures raise `RemoteError(status, message, retry_after_ms=, not_executed=, error_detail=, raw_status=)` (implemented in L5 under `ChannelError`).
- Local API misuse (e.g., calling `respond()` twice) raises `CallError(FAILED_PRECONDITION)` before wire I/O, and server handler faults raise `RpcError(status, message, detail=, retry_after_ms=)`.
- Both share the `ChannelError` / `ProtocolError` hierarchy.

---

## 18. Runtime (`MeshDispatcher` / `MeshClient`)

> **Implementation note:** The L6 runtime is implemented in `libs/proto/rpc/` via `MeshDispatcher` (`libs/proto/rpc/dispatcher.py`) and `MeshClient` (`libs/proto/rpc/mesh_client.py`), backed by `ServiceRegistry` / `ServiceCatalog` (`libs/proto/rpc/registry.py`) and `AdmissionController` (`libs/proto/rpc/admission.py`).

### 18.1 Server Dispatch Pipeline (Normative Order)

```
OPEN received
  1. Decode ChannelHello                → reset stream on failure (§4.3)
  2. Open-time auth (if configured)     → ERROR(UNAUTHENTICATED) + reset (§4.3)
  3. Admission (§15)                    → RESOURCE_EXHAUSTED / UNAVAILABLE + NOT_EXECUTED
  4. Resolve kind → ServiceSpec         → UNIMPLEMENTED + NOT_EXECUTED
  5. Resolve method → MethodSpec        → NOT_FOUND + NOT_EXECUTED
  6. Verify mode match                  → INVALID_ARGUMENT + NOT_EXECUTED
  7. Negotiate codec + schema (§7, §8)  → UNSUPPORTED_MEDIA + NOT_EXECUTED
  8. Bind CallContext (deadline, trace)
  9. Run server interceptors (§19)      → may terminate (+ NOT_EXECUTED)
 10. Invoke handler
 11. Finalize call (§17.2)
```

### 18.2 Client Open Pipeline

```
contract lookup → derive context (§13.3) → resolve (§14) → select endpoint →
acquire session lease → verify SPIFFE ID (§14.3) → OPEN → typed call → client interceptors
```

On close, the session lease is released **exactly once**. Circuit breakers treat `UNAVAILABLE`, transport faults, and `DEADLINE_EXCEEDED` as failures; application errors (e.g., `NOT_FOUND`) **MUST NOT** trip the breaker.

### 18.3 Public Surface (`MeshDispatcher` & `MeshClient`)

```python
# Server side (libs/proto/rpc/dispatcher.py)
catalog = ServiceRegistry().add(WorkerService()).build()
dispatcher = MeshDispatcher(spec=node_spec, catalog=catalog, interceptors=...)
await dispatcher.handle_stream(stream)
await dispatcher.drain(timeout_s=5.0); dispatcher.resume(); await dispatcher.close()

# Client side (libs/proto/rpc/mesh_client.py)
async with MeshClient(node_spec) as client:
    call = await client.open_unary(target, kind="aegis.worker/v1", contract=CANCEL)
    res = await call(CancelReq(...))
    # Also: open_server_stream(), open_client_stream(), open_bidi(), open_datagram(), open_rpc_call()
```

---

## 19. Interceptors

```python
class Interceptor(Protocol):
    async def server(self, call: ServerCallInfo, nxt) -> None: ...
    async def client(self, call: ClientCallInfo, nxt) -> None: ...
```

### 19.1 Fixed Execution Order

| Side | Chain Order |
|---|---|
| **Server** | `trace → authn-context → authz (requires_capability) → quota → audit → user… → handler` |
| **Client** | `trace-inject → deadline → credentials → user…` |

### 19.2 Rules

1. Interceptors receive the peer SPIFFE ID, `ChannelHello`, `MethodSpec`, and a mutable `metadata` map.
2. Pre-handler termination **MUST** use `fail()` (the runtime attaches `NOT_EXECUTED` automatically).
3. Interceptors **MUST NOT** read payloads unless declared as payload interceptors (which cannot set `NOT_EXECUTED` after consuming data).
4. Capability enforcement checks `MethodSpec.requires_capability`; methods without one are governed by node-level policy.

---

## 20. Core Protocols

Core protocols are standard L7 services with no special runtime privileges other than reserved admission capacity ([§15](#15-admission--priority)). In `libs/proto/rpc/builtin.py`, the implemented built-in services are registered under `sys.mesh.*` (`sys.mesh.health/v1`, `sys.mesh.discovery/v1`, and `sys.mesh.control/v1`).

| Kind | Methods | Capability / Scopes | Status |
|---|---|---|---|
| `sys.mesh.health/v1` | `health.check` (`UNARY`) | None | Implemented (`builtin.py`) |
| `sys.mesh.discovery/v1` | `discovery.describe` (`UNARY`) | `mesh:read` | Implemented (`builtin.py`) |
| `sys.mesh.control/v1` | `control.drain`, `control.resume` (`UNARY`, `IDEMPOTENT`) | `mesh:admin` | Implemented (`builtin.py`) |
| `aegis.events/v1` | `Publish` (`DATAGRAM`), `Subscribe` (`SERVER_STREAM`) | `events:publish`, `events:subscribe` | Reserved (M5) |
| `aegis.registry/v1` | `Register`, `Lookup`, `Watch` | `registry:write` (`Register`) | Reserved (M5) |
| `aegis.route/v1` | `Forward` (`BIDI`) | `route:forward` | Reserved (M6) |

### 20.1 `Describe` (`sys.mesh.discovery/v1.discovery.describe`)

In `libs/proto/rpc/builtin.py`, `DiscoveryService.describe` accepts `DescribeReq(index)` and returns `DescribeResp(total, kind, method, mode, digest)` for each registered method in the `ServiceCatalog`. The full node-level `Describe` metadata shape (limits & features) is reserved as:

```json
{
  "node":     { "peer_id": "str", "version": "str", "zone": "str" },
  "catalog":  "<§16.3 deterministic CBOR catalog>",
  "catalog_hash": "str (optional)",
  "limits":   {
    "max_message_bytes": "int",
    "max_fragments": "int",
    "max_concurrent_calls": "int",
    "max_deadline_ms": "int",
    "idempotency_ttl_s": "int",
    "content_types": ["str"]
  },
  "features": ["str"]
}
```

### 20.2 `sys.mesh.health/v1` Semantics

- States in `HealthResp.status`: `serving`, `draining`, `unknown`.
- A draining node reports `draining` for non-core kinds and `serving` for `CORE_KINDS` (`sys.mesh.health/v1`, `sys.mesh.discovery/v1`, `sys.mesh.control/v1`).

### 20.3 `aegis.events/v1` Semantics

- Topics are dotted names; subscriptions use glob patterns.
- Subscribers have bounded queues; slow consumers drop events and receive `{"type": "dropped", "count": n}`.
- Delivery is at-most-once across node restarts.

---

## 21. Overlay Relay (M6, Design Reserved)

- Implemented as `aegis.route/v1.Forward` (`BIDI`), keeping L4 strictly point-to-point.
- Hello extensions: `ROUTE_DST` (`0x1000`, SPIFFE ID, critical), `ROUTE_TTL` (`0x1001`, `u8`, critical), `ROUTE_PATH` (`0x1002`, appended by each hop).
- Each relay authenticates the previous hop, checks relay policy, decrements TTL (TTL `0` → `FAILED_PRECONDITION`), and splices both channels, propagating cancellation, deadlines, and credit bidirectionally.
- End-to-end confidentiality across relays requires `E2E_SEALED` (`0x0008`, reserved).

---

## 22. Protocol Limits

Every limit is configured and validated at component construction and enforced on the receive path.

| Limit | Default | Hard Cap / Bound | Layer |
|---|---|---|---|
| `MAX_HELLO_BYTES` | 3584 B | 3584 B | L5 |
| Hello fields | 32 | 32 | L5 |
| `MAX_ENVELOPE_BYTES` | 60 KiB | 60 KiB | L5 |
| `stream.max_send_chunk` minimum | — | `PREFIX_LEN + 64` (70 B) | L5 |
| `max_chunk_bytes` | `ChannelConfig` default | `min(config, stream.max_send_chunk)` | L5 |
| Envelope header section | 4096 B | 60 KiB − 6 B | L5 |
| Header fields per envelope | 32 | 256 | L5 |
| `max_message_bytes` | 4 MiB | 64 MiB | L5 |
| `max_fragments` | 1024 | — | L5 |
| `max_consecutive_control` | `ChannelConfig` default | — | L5 |
| `MAX_CREDIT` | — | `2^31 − 1` | L5 |
| `DETAIL` | 1024 B | 1024 B | L5 |
| `MESSAGE` | 256 chars | 256 chars | L5 |
| Stream reset reason length | — | 64 chars (truncated) | L5 |
| `terminal_fin_timeout` | 2 s | — | L5 |
| Accept-time auth error send timeout | 1 s | 1 s | L5 |
| `max_catalog_bytes` | 16 KiB | 64 KiB | L6 |
| `max_concurrent_calls` | 1024 | — | L6 |
| `reserved_core_calls` | 8 | — | L6 |
| `max_deadline_ms` | 300,000 ms | `2^32 − 1` | L6 |
| `idempotency_ttl_s` | 86,400 s | — | L6 |
| Resolver `ttl_s` / `stale_s` | 5 s / 60 s | — | L6 |


---

## 23. Compatibility & CI Rules

1. **Must-ignore:** Unknown non-critical app tags and unknown payload fields are preserved and ignored.
2. **Critical bit is a promise:** Set only when an uncomprehending receiver could act unsafely.
3. **Status codes are append-only:** Unknown codes map to `INTERNAL` with `raw_status` preserved.
4. **Major version in kind and schema ID:** Breaking changes to semantics, modes, or required headers require a new major version; nodes serve both during migration.
5. **Features are additive:** Discovered via `Describe`; clients **MUST** degrade gracefully if absent.
6. **No optional security:** Authorization-critical headers are marked critical; absence yields `UNAUTHENTICATED`.
7. **Every bound is declared:** Limits live in config ([§22](#22-protocol-limits)), never hard-coded in handlers.
8. **Core tag range is closed:** New core tags require a protocol revision; extensions use `0x1000+`.

---

## 24. Build Order & Exit Criteria

| Milestone | Scope | Exit Criteria |
|---|---|---|
| **M1** ✅ | Hello, envelope, fragmentation, status, `Channel` (mode, deadline, terminals) | Complete |
| **M1b** ✅ | Sans-I/O `ChannelProtocol`, `ERROR(CANCELLED)` ack (§3.3), unknown status (§6.2), required `METHOD`, `NOT_EXECUTED` wire header, `CREDIT` (§9), `CONTROL` (§10), fail-closed cancel/write-timeout (§13) | Complete |
| **M2a** ✅ | `MethodContract`, `MethodSpec`, `ServiceSpec`, `AuthSpec`, `@service` decorators, `ServiceRegistry`, `ServiceCatalog` | Golden catalog bytes; boot-time mismatch errors |
| **M2b** ✅ | 10 typed call classes (`_core.py`), `CallError`, `RpcError`, `CodecRegistry`, `TTLVStruct` schemas | All mode pairs tested over `Channel` |
| **M2c** ✅ | `MeshDispatcher` & `MeshClient` (`libs/proto/rpc/dispatcher.py`, `mesh_client.py`) | Pre-dispatch rejections; handler crash → clean `INTERNAL` |
| **M3** ✅ | Built-in `sys.mesh.*` services (`HealthService`, `DiscoveryService`, `ControlService` in `libs/proto/rpc/builtin.py`) | `Describe` round-trip; drain/resume state machine |
| **M4** | `InterceptorChain`, `RolePolicyEngine`, `AdmissionController` (implemented); full quota & audit pipeline | Order tests; capability denial → `PERMISSION_DENIED` + `NOT_EXECUTED` |
| **M5** | Discovery, `SessionPool`, retries, breaker, admission, `KEYED` idempotency | Retry-safety matrix tests; SPIFFE mismatch rejection |
| **M6** | Overlay relay (`aegis.route/v1`) | TTL loop-freedom; bidirectional cancel/credit propagation |
| **M7** | Conformance suite | Golden wire vectors; hostile-peer fuzzer |

---

## 25. Architectural Decisions & Deferred Features

### 25.1 Codec Negotiation

**Decision:** v1 uses symmetric codec negotiation.

`ChannelHello.CONTENT_TYPE` selects the codec for both request and response payloads (and `DETAIL`). `ACCEPT_TYPES` remains advisory.

Asymmetric codec negotiation is deferred to v2.

### 25.2 Payload Compression

**Decision:** Payload compression is deferred to v2.

The `COMPRESSED` flag and `CONTENT_CODING` header remain reserved. Implementations **MUST** reject compressed envelopes with `UNIMPLEMENTED` in v1.

Future compression support **MUST** define compressed and decompressed size limits, maximum expansion ratio, supported algorithms, and decompression resource limits.

### 25.3 Service Catalog Distribution

**Decision:** The service catalog remains an L6 responsibility.

The catalog **MUST NOT** be included in the L4 session handshake. Clients retrieve it through `sys.mesh.discovery/v1.discovery.describe` and cache it per session.

A catalog version or cryptographic hash (`catalog_hash`) **SHOULD** be included in the `Describe` response ([§20.1](#201-describe-sysmeshdiscoveryv1discoverydescribe)) to support cache validation.

### 25.4 `DRAIN` Semantics

**Decision:** `DRAIN` has standard runtime semantics with method-specific application behavior.

A `DRAIN` signal requests that the receiver stop admitting new logical work on the channel while allowing already accepted work to complete.

Each method defines what constitutes new work and how its handler responds to draining.

Channel draining (`CONTROL` `DRAIN`), session draining (L4), and node draining (`sys.mesh.control/v1.control.drain`) remain separate operations.

### 25.5 End-to-End Sealing

**Decision:** E2E sealing (`E2E_SEALED`) is reserved for v2 (post-M6) and requires a separate cryptographic design review.

The design **MUST**:
- Protect application payloads from relay intermediaries.
- Bind endpoint identities to authenticated SPIFFE identities.
- Use independent application-layer cryptographic keys.
- Provide authenticated encryption and replay protection.
- Define directional key derivation, nonce management, key rotation, and session termination.
- Avoid reuse of TLS private keys and Capchain signing keys.

HPKE, Noise, and standardized AEAD constructions **SHOULD** be evaluated before selecting the final protocol. No E2E sealing mechanism is required for v1.