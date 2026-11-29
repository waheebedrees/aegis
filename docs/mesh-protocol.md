# Aegis Mesh Protocol — Layers 5–7 Specification

**Status:** Draft v1.1 (supersedes `dev/specs.md`)  
**Scope:** Channel layer (L5), RPC runtime (L6), and application contract model (L7)  
**Related Specifications:**  
- [transport.md](./transport.md) — L4 multiplexed stream transport, byte flow control, and SPIFFE mTLS  
- [proto.md](./proto.md) — Current M1 `libs/proto` implementation reference  
- [capchain.md](./capchain.md) — Capability-chain authorization and proof-of-possession primitives  

> The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119.  
> Sections marked **[Δ code]** describe normative behavior that differs from the current M1 implementation and require code changes.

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
- [9. Message Credit (BIDI) — Milestone M1b](#9-message-credit-bidi--milestone-m1b)
- [10. Control Frames — Milestone M1b](#10-control-frames--milestone-m1b)
- [11. Idempotency](#11-idempotency)
- [12. Retries & NOT_EXECUTED](#12-retries--not_executed)
- [13. Deadlines, Cancellation & Context Propagation](#13-deadlines-cancellation--context-propagation)
- [14. Discovery & Endpoint Selection](#14-discovery--endpoint-selection)
- [15. Admission & Priority](#15-admission--priority)
- [16. RPC Contracts](#16-rpc-contracts)
- [17. Typed Call API](#17-typed-call-api)
- [18. Runtime (MeshNode)](#18-runtime-meshnode)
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
2. **L6 MUST NOT bypass L5 mode enforcement.** The typed call layer **MUST** only expose operations permitted by L5 for the active mode and role.
3. **L7 MUST NOT depend directly on L4 or L5 types.** Application code interacts solely through contracts and typed calls.

### 1.2 Component Boundaries

The following responsibilities are distinct. An implementation may surface them behind a unified facade, but **MUST NOT** conflate their semantics:

| Component | Mapping | Layer / Role |
|---|---|---|
| `ContractRegistry` | `kind → ServiceSpec` | L6 (shared) |
| `HandlerTable` | `(kind, method) → bound handler` | L6 (server only) |
| `CodecRegistry` | `content_type → Codec` | L6 (shared) |
| `SchemaRegistry` | `schema_id → validator / adapter` | L6 (shared) |
| `HeaderRegistry` | `tag → HeaderSpec` (separate `HELLO` and `MESSAGE` registries) | L5 (shared) |
| `Resolver` | `(target, kind) → [Endpoint]` | L6 (client only) |
| `SessionPool` | `Endpoint → Session lease` | L6 (client only) |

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

Every side sends **exactly one terminal envelope** (`END` or `ERROR`), followed immediately by transport `FIN`. Mode limits constrain only the count of `DATA` messages.

| Mode | Initiator `DATA` | Acceptor `DATA` | Semantics |
|---|---|---|---|
| `UNARY` | Exactly 1 | Exactly 1 | Single request, single response RPC |
| `CLIENT_STREAM` | 0..N | Exactly 1 | Client-streamed upload / batch ingest, single response |
| `SERVER_STREAM` | Exactly 1 | 0..N | Single request, server-streamed subscription / progress |
| `BIDI` | 0..N | 0..N | Independent bidirectional streams (agent dialogue, tool loop) |
| `DATAGRAM` | 0..N | **0** | Reliable, ordered one-way stream (not an unreliable datagram) |

### 3.2 Terminal Legality Rules

1. `END(OK)` is legal only when the sender's transmitted `DATA` count satisfies its mode limit:
   - `UNARY` (both sides), `CLIENT_STREAM` (acceptor), `SERVER_STREAM` (initiator): exactly 1 `DATA` message.
   - `DATAGRAM` (acceptor): exactly 0 `DATA` messages.
2. `ERROR(status != OK)` is legal **at any time**, including before any `DATA` is sent.
3. **Response Completion Rule [Δ code]:** In `UNARY`, `CLIENT_STREAM`, and `DATAGRAM`, the acceptor **MUST NOT** send `END(OK)` before receiving the initiator's `END(OK)`. The acceptor **MAY** send `ERROR` earlier. Enforced by the L6 runtime.
4. In `SERVER_STREAM` and `BIDI`, the acceptor **MAY** send its terminal before the initiator finishes. The initiator **MAY** continue sending within mode limits until it sends its own terminal.

### 3.3 Receiving `ERROR` **[Δ code]**

Receiving an `ERROR` envelope transitions the channel to a terminally failed state (terminal errors are sticky). The receiving side:

- **MUST** stop sending `DATA` immediately, and
- if its sending half is still open, **MUST** close it by sending `ERROR(CANCELLED)` followed by `FIN`, or by resetting the L4 stream.

### 3.4 `DATAGRAM` Lifecycle

- The initiator sends `0..N` `DATA` messages followed by `END(OK)`.
- The acceptor never sends `DATA`. After consuming the initiator's terminal, it sends `END(OK)` (or `ERROR` at any time to reject the stream).
- *"Fire-and-forget"* means the caller does not wait for a reply payload. The runtime **SHOULD** still read the acceptor's terminal, bounded by `terminal_fin_timeout`, for clean closure. If the caller explicitly opts out of waiting (`wait=False`), the runtime **MAY** reset the stream after sending `END(OK)`, in which case delivery is not confirmed.

---

## 4. ChannelHello (OPEN Payload)

`ChannelHello` is the TLV payload carried in the L4 `OPEN` frame. It is bounded to `MAX_HELLO_BYTES` (**3584 bytes**) and at most **32 fields**.

### 4.1 Fields

| Tag | Name | Type / Bounds | Critical | Required | Notes |
|---|---|---|---|---|---|
| `0x0001` | `MODE` | `u8` | Yes | Yes | One of `Mode` ([§3.1](#31-mode-and-role-matrix)) |
| `0x0002` | `CONTENT_TYPE` | ASCII 1..64 | Yes | Yes | Channel codec ([§7](#7-content-negotiation)) |
| `0x0003` | `METHOD` | ASCII 1..128 | Yes | **Yes (all modes)** | **[Δ code]** Currently optional for `DATAGRAM` |
| `0x0004` | `DEADLINE_MS` | `u32` | No | No | Relative deadline; `0` or absent = none |
| `0x0005` | `CORRELATION_ID` | 16 bytes | No | No | Cross-hop correlation identifier |
| `0x0006` | `TRACE_PARENT` | ASCII 1..64 | No | No | W3C `traceparent` |
| `0x0007` | `IDEMPOTENCY_KEY` | 1..32 bytes | No | No | Required for `KEYED` methods ([§11](#11-idempotency)) |
| `0x0008` | `ACCEPT_TYPES` | ASCII CSV 1..256 | No | No | Advisory only ([§7](#7-content-negotiation)) |
| `0x0009` | `SCHEMA_ID` | ASCII 1..128 | No | No | Default request schema ([§8](#8-schemas--payload-validation)) |
| `0x000A` | `PRIORITY` | `u8` (0..7) | No | No | Higher = more urgent; `0` is default |
| `0x000B` | `INITIAL_CREDIT` | `u32` (`1..2^31-1`) | No | No | `BIDI` only; enables message credit ([§9](#9-message-credit-bidi--milestone-m1b)) |
| `0x1000+` | *extensions* | — | Per TLV | No | See [§2.2](#22-reserved-namespaces--tag-ranges) |

### 4.2 Canonical Encoding Rules

1. Tags **MUST** be emitted in strictly ascending order with no duplicates.
2. Encoding is canonical: a decoder **MUST** reject any hello that does not re-encode byte-for-byte identically to its input.
3. Unknown **critical** extension: reject with `UNIMPLEMENTED`.
4. Unknown **non-critical** extension: accept and preserve in `hello.extensions` for interceptors.
5. Canonical hello bytes serve as the input for audit hashing and idempotency fingerprinting.

### 4.3 Acceptor Behavior on Invalid Hello

If `ChannelHello` fails decoding, the acceptor **MUST** reset the L4 stream with reason `bad_hello`. No envelope is sent because no channel was established.

---

## 5. Envelope Wire Format & Fragmentation

### 5.1 Binary Layout

Exactly one envelope is carried per L4 transport chunk, bounded to `MAX_ENVELOPE_BYTES` (**60 KiB**). Each envelope begins with a 6-byte big-endian prefix (`>BBHH`), followed by `hlen` bytes of TLV headers, followed by the payload:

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
| `0x000D` | `CONTROL_SEQ` | `u64 >= 1` | Must | `CONTROL` | Strictly increasing per sender |
| `0x000E` | `DRAIN` | ASCII 0..256 | Must | `CONTROL` | Channel-scoped drain signal |
| `0x000F` | `NOT_EXECUTED` | 0 bytes | — | `ERROR` | **[Δ code] New.** Pre-dispatch rejection marker ([§12.2](#122-not_executed-δ-code)) |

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
3. Accumulated message bytes **MUST NOT** exceed `max_message_bytes` (default 4 MiB, hard cap 64 MiB); exceeding this is `RESOURCE_EXHAUSTED`.
4. Fragment count **MUST NOT** exceed `max_fragments` (default 1024).
5. An incomplete message at terminal arrival or transport `FIN` is `MALFORMED`.
6. The logical message's header set is the first fragment's header set (exposed as `Message.headers`).

---

## 6. Status Codes & Error Mapping

### 6.1 Canonical Registry

Status codes are **append-only** — never renumbered or reused. Removed codes remain reserved. New failure semantics **SHOULD** be expressed in `DETAIL`, not as new top-level codes.

| Code | Name | Retry Class | Typical Emitter |
|---|---|---|---|
| `0` | `OK` | — | Both |
| `1` | `CANCELLED` | Never | Both |
| `2` | `INVALID_ARGUMENT` | Never | Handler |
| `3` | `DEADLINE_EXCEEDED` | Never (budget spent) | Runtime |
| `4` | `NOT_FOUND` | Never | Runtime / Handler |
| `5` | `ALREADY_EXISTS` | Never | Handler |
| `6` | `PERMISSION_DENIED` | Never | Authz |
| `7` | `RESOURCE_EXHAUSTED` | Retryable | Admission / Quota |
| `8` | `FAILED_PRECONDITION` | Never | Handler / Runtime |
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

### 6.2 Unknown Status Codes **[Δ code]**

A receiver encountering an unregistered numeric status value:

1. **MUST NOT** treat the terminal as `MALFORMED`.
2. **MUST** map its semantics to `INTERNAL`.
3. **MUST** preserve the raw numeric value for diagnostics (e.g., `RemoteError.raw_status`).

### 6.3 Local Failure Mapping

| Local Failure | Mapped Status |
|---|---|
| Transport or session lost | `UNAVAILABLE` |
| L4 stream reset by peer | `CANCELLED` |
| L4 byte-credit violation | `RESOURCE_EXHAUSTED` |
| Channel deadline expired | `DEADLINE_EXCEEDED` |
| Codec decode failure (server, request) | `INVALID_ARGUMENT` |
| Codec decode failure (client, response) | `INTERNAL` (local); channel is cancelled |
| Schema validation failure (request) | `INVALID_ARGUMENT` |
| Unhandled handler exception | `INTERNAL` (message is exception class name only; never include stack trace) |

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

## 9. Message Credit (BIDI) — Milestone M1b

Byte-level flow control is handled by L4. Message credit provides optional application-level backpressure when individual messages trigger expensive work.

1. **Enablement:** Enabled only when `hello.INITIAL_CREDIT` is present. Valid only in `BIDI`; presence in any other mode is `MALFORMED`.
2. **Initial Window:** `INITIAL_CREDIT` sets the initial message window in **both** directions.
3. **Consumption:** Each logical message consumes 1 credit, charged when its first fragment is sent.
4. **Replenishment:** Receivers grant credit via a `CREDIT` envelope carrying the `CREDIT` header (`1..2^31-1`). Credit accumulates; exceeding `2^31-1` total is `MALFORMED`.
5. **Violation:** Sending `DATA` with zero remaining credit is `MALFORMED`, terminating the channel.
6. **Placement:** `CREDIT` is permitted only between complete messages, never mid-fragment.
7. **Half-Close Release:** Receiving the peer's terminal disables message credit for the local send direction (L4 byte flow control still applies).
8. **Delivery:** `CREDIT` envelopes are consumed internally by L5 and **MUST NOT** be surfaced by `recv_message()`.
9. **Local API:** Granted via `channel.grant_credit(n)`. Outbound sends with zero credit block, bounded by the operation deadline.

---

## 10. Control Frames — Milestone M1b

`CONTROL` envelopes carry channel-scoped out-of-band signals:

1. **Sequencing:** `CONTROL_SEQ` **MUST** be strictly increasing per sender. Non-increasing values are `MALFORMED`.
2. **Credential Rotation:** Carries `CREDENTIAL_TOKEN`, optional `CREDENTIAL_POP`, and `CONTROL_SEQ`. Validated against the peer's SPIFFE ID; failure terminates the channel with `UNAUTHENTICATED`.
3. **Drain:** `DRAIN` signals *"no new work on this channel; finish in-flight work"*. Semantics are method-defined. (Session-level draining is an L4 concern.)
4. **Placement:** Allowed only between complete messages while the sender's send half is open.
5. **Delivery:** Surfaced via `channel.controls()` (async iterator); **MUST NOT** be returned by `recv_message()`.
6. **Interim Behavior [Δ code]:** Until M1b ships, received `CONTROL` or `CREDIT` envelopes **MUST** terminate the channel with `UNIMPLEMENTED` (not `MALFORMED`), and `hello.INITIAL_CREDIT` **MUST** be rejected with `UNIMPLEMENTED` at hello time.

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

The `NOT_EXECUTED` trailer (`0x000F`, 0 bytes, `ERROR` only) asserts that the handler was never invoked and no request `DATA` was processed.

The runtime **MUST** set `NOT_EXECUTED` on every pre-dispatch rejection:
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

1. `DEADLINE_MS` is relative; the acceptor computes its absolute deadline upon receiving `OPEN`.
2. Every operation's effective timeout is `min(caller_timeout, channel_remaining)`, including lock acquisition waits.
3. On channel deadline expiration, the channel terminates with `DEADLINE_EXCEEDED` (send `ERROR(DEADLINE_EXCEEDED)` if send half is open, otherwise reset stream).
4. A timeout on a single receive is recoverable; a timeout after send I/O begins is terminal.

### 13.2 Cancellation

| Kind | Mechanism | Peer Observation |
|---|---|---|
| **Graceful** | `ERROR(CANCELLED)` + `FIN` | `RemoteError(CANCELLED)` |
| **Hard** | L4 stream reset | `CANCELLED` |

Implementations **SHOULD** attempt graceful cancellation first, falling back to hard reset after `terminal_fin_timeout`. Server channel termination **MUST** cancel the handler task. Simultaneous mutual cancellation resolves cleanly to `CANCELLED` on both sides.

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
3. **Catalog Check:** The client **SHOULD** invoke `aegis.meta/v1.Describe` once per new session to verify kind/mode compatibility and cache features/limits; mismatches evict the endpoint for that kind with `UNIMPLEMENTED`.

### 14.4 Endpoint Selection

1. **Filter:** Exclude endpoints not serving `kind`, with open circuit breakers, or in the retry exclude set.
2. **Locality:** Prefer same-zone endpoints; fall back to all remaining endpoints if none exist.
3. **Load Balance:** Default is power-of-two-choices on in-flight call count.
4. **Breaker Semantics:** Availability checks **MUST NOT** mutate breaker state; only the selected endpoint acquires a probe permit.

---

## 15. Admission & Priority

1. Nodes enforce `max_concurrent_calls`. Calls to `aegis.health/v1` and `aegis.control/v1` draw from a separate `reserved_core_calls` pool (default `8`) and are never starved by user traffic.
2. Admission **MUST** be atomic (check-and-acquire in one step).
3. On capacity exhaustion:
   - If `queue_limit == 0` (default): reject immediately with `ERROR(RESOURCE_EXHAUSTED)` + `NOT_EXECUTED` + `RETRY_AFTER_MS`.
   - If queued: wait at most `min(queue_timeout_s, channel_remaining)`, ordered by `PRIORITY` descending, then FIFO.
4. While draining, new calls are rejected with `ERROR(UNAVAILABLE)` + `NOT_EXECUTED`; in-flight calls may complete within `drain_timeout_s`.

---

## 16. RPC Contracts

### 16.1 Specification Objects

```python
class Idempotency(Enum):
    NONE = ...
    IDEMPOTENT = ...
    KEYED = ...

@dataclass(frozen=True)
class MethodSpec:
    name: str
    mode: Mode
    request_schemas: frozenset[str] = frozenset()
    response_schema: str = ""
    idempotency: Idempotency = Idempotency.NONE
    requires_capability: str | None = None
    max_message_bytes: int | None = None     # <= channel max_message_bytes

@dataclass(frozen=True)
class ServiceSpec:
    kind: str
    methods: Mapping[str, MethodSpec]
    default_content_type: str = "application/cbor"
    features: frozenset[str] = frozenset()
```

Contracts are **pure data** with no handler references and **MUST** be importable by clients without pulling in server implementations.

### 16.2 Declaration & Boot-Time Validation

Services declare contracts via a `Service` builder on the service class:

```python
class WorkerService:
    rpc = Service("aegis.worker/v1", features={"execute", "cancel"})

    @rpc.bidi("Execute",
              request_schemas={"aegis.worker.execute.req/v1"},
              response_schema="aegis.worker.execute.event/v1")
    async def execute(self, call: BidiServerCall[ExecuteReq, ExecuteEvent]) -> None: ...

    @rpc.unary("Cancel",
               request_schemas={"aegis.worker.cancel.req/v1"},
               response_schema="aegis.worker.cancel.res/v1",
               idempotency=Idempotency.IDEMPOTENT)
    async def cancel(self, call: UnaryServerCall[CancelReq, CancelRes]) -> None: ...

WORKER_V1: ServiceSpec = WorkerService.rpc.spec
```

Registration **MUST** fail at boot (never at first RPC) if:
1. Decorator mode mismatches the annotated call class.
2. Method names collide within a service.
3. Any contract method lacks a bound handler.
4. A `kind` is registered more than once on a node.

### 16.3 Deterministic Catalog

- `ContractRegistry.catalog()` emits **deterministic CBOR** (RFC 8949 §4.2.1), bounded to `max_catalog_bytes` (default `16 KiB`).
- Services are sorted by `kind`; methods are sorted by `name`.
- Each method entry includes `mode`, `request_schemas`, `response_schema`, `idempotency`, `requires_capability`, and `max_message_bytes`.
- Served via `aegis.meta/v1.Describe`.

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

### 17.4 Application Errors **[Δ code]**

- Remote failures raise `RemoteError(status, message, retry_after_ms, detail, not_executed, raw_status)`.
- Local API misuse (e.g., calling `respond()` twice) raises `CallError(FAILED_PRECONDITION)` before wire I/O.
- Both inherit from `ProtocolError`.

---

## 18. Runtime (`MeshNode`)

### 18.1 Server Dispatch Pipeline (Normative Order)

```
OPEN received
  1. Decode ChannelHello                → reset stream on failure (§4.3)
  2. Admission (§15)                    → RESOURCE_EXHAUSTED / UNAVAILABLE + NOT_EXECUTED
  3. Resolve kind → ServiceSpec         → UNIMPLEMENTED + NOT_EXECUTED
  4. Resolve method → MethodSpec        → NOT_FOUND + NOT_EXECUTED
  5. Verify mode match                  → INVALID_ARGUMENT + NOT_EXECUTED
  6. Negotiate codec + schema (§7, §8)  → UNSUPPORTED_MEDIA + NOT_EXECUTED
  7. Bind CallContext (deadline, trace)
  8. Run server interceptors (§19)      → may terminate (+ NOT_EXECUTED)
  9. Invoke handler
 10. Finalize call (§17.2)
```

### 18.2 Client Open Pipeline

```
contract lookup → derive context (§13.3) → resolve (§14) → select endpoint →
acquire session lease → verify SPIFFE ID (§14.3) → OPEN → typed call → client interceptors
```

On close, the session lease is released **exactly once**. Circuit breakers treat `UNAVAILABLE`, transport faults, and `DEADLINE_EXCEEDED` as failures; application errors (e.g., `NOT_FOUND`) **MUST NOT** trip the breaker.

### 18.3 Public Surface

```python
node.register(service_instance)
await node.serve(listener)
await node.drain(timeout_s); node.resume(); await node.close()

call = await node.open(
    spec, method, target=..., deadline=..., priority=...,
    idempotency_key=..., headers=...
)
await node.unary(spec, method, req, target=...)
node.server_stream(spec, method, req, target=...)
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

Core protocols are standard L7 services with no special runtime privileges other than reserved admission capacity ([§15](#15-admission--priority)).

| Kind | Methods | Capability |
|---|---|---|
| `aegis.meta/v1` | `Describe` (`UNARY`, `IDEMPOTENT`), `Ping` (`UNARY`, `IDEMPOTENT`) | None |
| `aegis.health/v1` | `Check` (`UNARY`), `Watch` (`SERVER_STREAM`) | None |
| `aegis.control/v1` | `Drain`, `Resume`, `Shutdown`, `Stats` (`UNARY`) | `control:<verb>` |
| `aegis.events/v1` | `Publish` (`DATAGRAM`), `Subscribe` (`SERVER_STREAM`) | `events:publish`, `events:subscribe` |
| `aegis.registry/v1` | `Register`, `Lookup`, `Watch` (optional, M5) | `registry:write` (`Register`) |
| `aegis.route/v1` | `Forward` (`BIDI`, M6) | `route:forward` |

### 20.1 `Describe` Response (`aegis.meta.describe.res/v1`)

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

### 20.2 `aegis.health/v1` Semantics

- States: `SERVING`, `DEGRADED`, `NOT_SERVING`.
- A draining node reports `NOT_SERVING`.
- `Watch` emits the current state immediately, followed by each state transition.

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

| Limit | Default | Hard Cap | Layer |
|---|---|---|---|
| `MAX_HELLO_BYTES` | 3584 B | 3584 B | L5 |
| Hello fields | 32 | 32 | L5 |
| `MAX_ENVELOPE_BYTES` | 60 KiB | 60 KiB | L5 |
| Envelope header section | 4096 B | 60 KiB − 6 B | L5 |
| Header fields per envelope | 32 | 256 | L5 |
| `max_message_bytes` | 4 MiB | 64 MiB | L5 |
| `max_fragments` | 1024 | — | L5 |
| `DETAIL` | 1024 B | 1024 B | L5 |
| `MESSAGE` | 256 chars | 256 chars | L5 |
| `terminal_fin_timeout` | 2 s | — | L5 |
| `max_catalog_bytes` | 16 KiB | 64 KiB | L6 |
| `max_concurrent_calls` | 1024 | — | L6 |
| `reserved_core_calls` | 8 | — | L6 |
| `max_deadline_ms` | 300,000 ms | `2^32 - 1` | L6 |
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
| **M1** ✅ | Hello, envelope, fragmentation, status, `Channel` (mode, deadline, terminals) | Complete (see `[Δ code]` items for v1.1 deltas) |
| **M1b** | `[Δ code]` fixes + `CREDIT`/`CONTROL` (or interim `UNIMPLEMENTED`) | Property tests for credit/control placement; `DATAGRAM` lifecycle tests |
| **M2a** | `MethodSpec`, `ServiceSpec`, `Service` builder, `ContractRegistry`, catalog | Golden catalog bytes; boot-time mismatch errors |
| **M2b** | 10 typed call classes, `CodecRegistry`, `SchemaRegistry` | All mode pairs tested over in-memory `ByteStream` |
| **M2c** | Minimal `MeshNode` (dispatch §18.1, `open()`, finalization) | Pre-dispatch rejections carry `NOT_EXECUTED`; handler crash → clean `INTERNAL` |
| **M3** | Core services (`meta`, `health`, `control`, `events`) | `Describe` round-trip; drain/resume state machine |
| **M4** | Interceptors (trace, capability authz, quotas, audit) | Order tests; capability denial → `PERMISSION_DENIED` + `NOT_EXECUTED` |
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

The catalog **MUST NOT** be included in the L4 session handshake. Clients retrieve it through `aegis.meta/v1.Describe` and cache it per session.

A catalog version or cryptographic hash (`catalog_hash`) **SHOULD** be included in the `Describe` response ([§20.1](#201-describe-response-aegismetadescriberesv1)) to support cache validation.

### 25.4 `DRAIN` Semantics

**Decision:** `DRAIN` has standard runtime semantics with method-specific application behavior.

A `DRAIN` signal requests that the receiver stop admitting new logical work on the channel while allowing already accepted work to complete.

Each method defines what constitutes new work and how its handler responds to draining.

Channel draining (`CONTROL` `DRAIN`), session draining (L4), and node draining (`aegis.control/v1.Drain`) remain separate operations.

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


