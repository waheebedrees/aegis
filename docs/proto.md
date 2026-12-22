# Wire Protocol & Messaging (`libs/proto`)

> **Note:** This document describes the `libs/proto` messaging and RPC stack. For the normative **Layers 5–7 protocol specification** (including target L5/L6 separation, typed calls, contracts, core services, and M1b–M7 milestones), see [mesh-protocol.md](./mesh-protocol.md).

The **proto** package implements the secure, mode-enforced, deadline-aware application messaging and RPC layers for Aegis. It sits between the L4 stream transport (`libs/proto/stream`) and application-level workloads, providing contract-driven RPC dispatch (`libs/proto/rpc`), structured envelope framing, type-safe TLV metadata headers, anti-bomb deserialization codecs, message fragmentation, and canonical error dispatch.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ Application Workloads (Orchestrator, Worker, Admission Gateway)             │
│   @service / @unary / MeshDispatcher / MeshClient                           │
├─────────────────────────────────────────────────────────────────────────────┤
│ libs/proto/rpc/ — L6 RPC Dispatch, Client, Registry, Policy & Built-ins     │
│   MeshDispatcher • MeshClient • ServiceRegistry • AdmissionController       │
├─────────────────────────────────────────────────────────────────────────────┤
│ libs/proto/contracts/ — Service Contracts & TTLV Schemas                    │
│   ServiceSpec • MethodContract • TTLVStruct • AuthSpec                      │
├─────────────────────────────────────────────────────────────────────────────┤
│ libs/proto/channel/ — Mode-enforced, deadline-aware Channel                 │
│   Channel • open_channel / accept_channel • _Operation • Two-phase FIN      │
├─────────────────────────────────────────────────────────────────────────────┤
│ libs/proto/codecs/ — Anti-bomb Codecs with Pre-scan Validation              │
│   RawCodec • JsonCodec • CborCodec • CodecLimits (depth, bytes, items)      │
├─────────────────────────────────────────────────────────────────────────────┤
│ libs/proto/channel/fragment.py — Bounded Message Segmentation               │
│   Fragmenter • Reassembler (MAX_FRAGMENTS, MAX_MESSAGE_BYTES)               │
├─────────────────────────────────────────────────────────────────────────────┤
│ libs/proto/channel/envelope.py — 6-Byte Prefix + TLV Metadata Framing       │
│   Envelope (ver, type, flags, hlen) • TLV Registry • Headers               │
├─────────────────────────────────────────────────────────────────────────────┤
│ libs/proto/net.py — Session & Connection Orchestration                      │
│   Listener • Dialer • serve() • mTLS Context Builders                       │
├─────────────────────────────────────────────────────────────────────────────┤
│ libs/proto/stream/ — L4 Multiplexed Stream Transport (ByteStream)           │
│   Session • Stream • StreamMultiplexer • ControlPlane • Host                │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 1. Threat Model & Safety Invariants

| Adversary / Hazard | Attack Mechanism | Defense in `libs/proto` |
|---|---|---|
| **Deserialization Bomb** | Payload contains 10,000-level nested arrays or huge object graphs | `CodecLimits.max_depth` (default 32) pre-scanned in linear time before deserialization; `max_items` (4096) and `max_bytes` enforced strictly. |
| **Numeric Ambiguity / Poisoning** | Attacker injects `NaN`, `+Inf`, `-Inf`, or duplicate dictionary keys | Codecs strictly reject `NaN`/`Inf` (unless explicitly opted in) and reject duplicate keys or unassigned CBOR tags. |
| **Frame & Buffer Bloat** | Attacker claims 4GB message length or sends unbounded fragments | Envelope prefix enforces `MAX_ENVELOPE_BYTES` (60 KB) and `MAX_HDR_BYTES` (4 KB); `Fragmenter` enforces `MAX_FRAGMENTS` (1024) and `MAX_MESSAGE_BYTES` (16 MB). |
| **Protocol Confusion / Desync** | Incomplete messages, interleaved sends, or sending after terminal frames | Per-channel `_send_lock` and `_recv_lock`; strict `SendState` and `RecvState` machines; operations executed inside `_Operation` context managers. |
| **Half-Closed Zombie Channels** | Peer sends `END` or `ERROR` but leaves stream open indefinitely | **Two-phase terminal validation:** Terminal envelope must be followed immediately by transport FIN, bounded by `terminal_fin_timeout`. |
| **Deadline Drift & Hangs** | Slow-drip chunk delivery intended to bypass operation timeouts | Strict distinction: channel deadline (wall-clock, terminal) vs per-operation timeout (recoverable before transport I/O starts). Any timeout after write begins is permanently terminal. |

---

## 2. Envelope Wire Format (`channel/envelope.py`)

All transport chunks carry structured envelopes. The binary layout consists of a mandatory 6-byte packed header prefix, followed by `hlen` bytes of TLV metadata headers, followed by the bounded payload:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Version (u8) |   Type (u8)   |   Flags (u8)  | Reserved (u8) |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Header Length (u16)      |         Payload ...           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           TLV Metadata Headers (hlen bytes)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Payload Bytes (len - 6 - hlen)                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 2.1 Wire Constants

* `ENVELOPE_VERSION`: `1`
* `PREFIX_LEN`: `6` bytes (`struct.Struct(">BBHH")` packing `(ver, type, flags, hlen)`)
* `MAX_ENVELOPE_BYTES`: `61,440` bytes (60 KB)
* `MAX_HDR_BYTES`: `4,096` bytes (4 KB)
* `MAX_HELLO_BYTES`: `3,584` bytes

### 2.2 Message Types (`MsgType`)

| Type Name | Wire ID | Allowed Flags | Description |
|---|---|---|---|
| `DATA` | `0x01` | `MORE`, `COMPRESSED` | Carries application data or fragments. |
| `END` | `0x02` | `None` | Normal half-close / completion signal from sender. |
| `ERROR` | `0x03` | `None` | Terminal application-level error with status and message. |
| `PING` | `0x04` | `None` | Heartbeat probe carrying nonce. |
| `PONG` | `0x05` | `None` | Heartbeat acknowledgment. |
| `WINDOW_UPDATE` | `0x06` | `None` | Flow-control credit advertisement. |
| `HELLO` | `0x07` | `None` | Initial handshake frame establishing communication mode. |

### 2.3 Message Flags (`MsgFlag`)

* `FLAG_MORE = 0x01`: Indicates more fragments of this message follow.
* `FLAG_COMPRESSED = 0x02`: Reserved for compression. In M1, decoding fails closed with `UNSUPPORTED_MEDIA` if set, preventing decompression bombs from reaching application codecs.

---

## 3. Communication Modes (`channel/hello.py`)

A channel is negotiated upon establishment via a `ChannelHello` envelope carrying the target mode:

```python
class Mode(enum.IntEnum):
    UNARY = 1          # 1 request message -> 1 response message
    CLIENT_STREAM = 2  # N request messages (END) -> 1 response message
    SERVER_STREAM = 3  # 1 request message -> N response messages (END)
    BIDI = 4           # N request messages (END) <-> N response messages (END)
    DATAGRAM = 5       # Unidirectional fire-and-forget message
```

### Mode Transition Rules

1. **`UNARY`**: Client sends exactly 1 message and sends `END`. Server responds with exactly 1 message and sends `END`. Sending additional messages violates protocol.
2. **`CLIENT_STREAM`**: Client sends 1 or more messages terminated by `END`. Server replies with 1 message and `END`.
3. **`SERVER_STREAM`**: Client sends 1 message and `END`. Server streams 1 or more messages terminated by `END`.
4. **`BIDI`**: Both endpoints stream arbitrarily, each independently closing its transmit side with `END`.
5. **`DATAGRAM`**: Single message sent without waiting for reply or transport acknowledgment.

---

## 4. Channel State Machine (`channel/channel.py`)

The `Channel` class coordinates message-level concurrency and state enforcement over an underlying `ByteStream` (provided by `libs/proto/stream`).

```
                    ┌─────────────────────────┐
                    │          IDLE           │
                    └────────────┬────────────┘
                                 │ send() / recv()
                                 ▼
                    ┌─────────────────────────┐
                    │         ACTIVE          │
                    └────────────┬────────────┘
                                 │ send_end() / recv END
                                 ▼
                    ┌─────────────────────────┐
                    │      HALF_CLOSED        │
                    └────────────┬────────────┘
                                 │ transport FIN received
                                 ▼
                    ┌─────────────────────────┐
                    │         CLOSED          │
                    └─────────────────────────┘
```

### 4.1 Concurrency & Locking
* **Single Event Loop Concurrency:** Safe for concurrent asyncio tasks on the same loop; not thread-safe.
* `_send_lock`: Serializes message fragmentation, transmission, and terminal frames.
* `_recv_lock`: Serializes frame assembly, decoding, and access to the reassembler.

### 4.2 Two-Phase Terminal Validation
When a channel receives or sends a terminal frame (`END` or `ERROR`):
1. The terminal envelope is processed and the local state moves to terminal.
2. The channel **must observe a transport FIN** from the underlying stream within `terminal_fin_timeout`.
3. If the peer sends further frames or fails to FIN the transport stream, the channel fails closed with `PROTOCOL_VIOLATION`.

### 4.3 Error Stickiness
Once a terminal error occurs on a channel (`ChannelError`, `StreamError`, or `TransportError`), that error is **sticky**: all subsequent calls to `send()` or `recv()` immediately re-raise the terminal error without attempting further I/O.

---

## 5. Anti-Bomb Codecs (`codecs/codecs.py`)

Aegis provides hardened, limit-enforcing codecs: `RawCodec`, `JsonCodec`, and `CborCodec`.

### 5.1 Security Invariants (`CodecLimits`)

```python
@dataclass(frozen=True, slots=True)
class CodecLimits:
    max_bytes: int = 48 * 1024    # 48 KB default
    max_depth: int = 32           # Max recursive nesting depth
    max_items: int = 4096         # Max total collection elements
    allow_nan: bool = False       # Reject NaN / +/-Inf by default
```

### 5.2 Protection Mechanisms

* **Linear Pre-Scan Depth Checks:** Defeats JSON recursion bombs before invoking standard library parsers.
* **Item Count Tracking:** Prevents memory exhaustion attacks via massive collections of empty objects.
* **Strict Numeric Validation:** Rejects non-finite floats (`NaN`, `Inf`) unless explicitly configured.
* **CBOR Hardening:**
  * Rejects indefinite-length strings, arrays, and maps.
  * Rejects unknown tags and unassigned simple values.
  * Rejects duplicate map keys.
  * Verifies length headers against remaining buffer size.
  * Rejects trailing unparsed bytes.

---

## 6. Message Fragmentation (`channel/fragment.py`)

When an application message exceeds `MAX_ENVELOPE_BYTES - hlen - PREFIX_LEN`:

1. **`Fragmenter`** splits the encoded byte payload into sequential chunks:
   - Each chunk except the last carries `FLAG_MORE = 0x01`.
   - The final chunk has `FLAG_MORE = 0x00`.
2. **`Reassembler`** validates inbound fragments:
   - Fragment count cannot exceed `DEFAULT_MAX_FRAGMENTS` (`1024`).
   - Total accumulated bytes cannot exceed `DEFAULT_MAX_MESSAGE_BYTES` (`16 MB`).
   - Any gap, non-sequential index, or unexpected flag change triggers `MALFORMED_FRAGMENT` and terminates the channel.

---

## 7. Network Orchestration (`libs/proto/net.py`)

`net.py` provides clean connection and session lifecycle primitives for servers and clients.

### 7.1 Server Setup with `Listener`

```python
from libs.proto.net import Listener, ListenerConfig, make_server_ssl_context
from libs.proto.channel import accept_channel

ssl_ctx = make_server_ssl_context(
    certfile="certs/server.crt",
    keyfile="certs/server.key",
    cafile="certs/ca.crt",
    alpn="aegis/v1",
)

listener = Listener(
    config=ListenerConfig(
        host="0.0.0.0",
        port=8443,
        ssl_context=ssl_ctx,
    )
)

async with listener:
    async for session in listener:
        # Accept L4 streams and upgrade to application channels
        stream = await session.accept()
        channel = await accept_channel(stream)
        msg = await channel.recv()
        await channel.send({"status": "acknowledged"})
        await channel.close()
```

### 7.2 Client Setup with `Dialer`

```python
from libs.proto.net import Dialer, DialerConfig, make_client_ssl_context
from libs.proto.channel import open_channel, Mode

ssl_ctx = make_client_ssl_context(
    certfile="certs/client.crt",
    keyfile="certs/client.key",
    cafile="certs/ca.crt",
    alpn="aegis/v1",
)

dialer = Dialer(
    config=DialerConfig(
        host="127.0.0.1",
        port=8443,
        ssl_context=ssl_ctx,
    )
)

session = await dialer.dial()
stream = await session.open_stream(kind="rpc")
channel = await open_channel(stream, mode=Mode.UNARY)

await channel.send({"action": "query", "id": 1234})
reply = await channel.recv()
await channel.close()
```

---

## 8. RPC Layer (`libs/proto/rpc/`)

The L6 RPC layer lives in `libs/proto/rpc/` and builds typed, contract-enforced RPC dispatch and client invocation on top of `Channel` and `libs/proto/contracts/`.

### 8.1 Service Declaration & Registry (`service.py`, `registry.py`)

* Services are declared using `@service(kind)` and method decorators (`@unary`, `@client_stream`, `@server_stream`, `@bidi`, `@datagram`) bound to `MethodContract` definitions.
* `ServiceRegistry` collects service instances (reserving the `sys.` prefix unless `allow_reserved=True`) and builds an immutable `ServiceCatalog` mapping `(kind, method, digest)` to `BoundMethod` handlers.

### 8.2 Server Dispatch & Client (`dispatcher.py`, `mesh_client.py`, `_core.py`)

* **`MeshDispatcher`**: Accepts incoming streams via `Channel.accept_channel`, enforces per-plane admission (`AdmissionController`), validates contract digests (`HELLO_EXT_CONTRACT_DIGEST`) and modes, executes `InterceptorChain`, and dispatches to typed server calls (`UnaryServerCall`, `ClientStreamServerCall`, `ServerStreamServerCall`, `BidiServerCall`, `DatagramServerCall`).
* **`MeshClient`**: Dials peers over `Dialer`, derives outbound deadlines/tracing via `derive_outbound_context`, opens channels with contract digest extensions, and returns typed client calls (`UnaryClientCall`, `ClientStreamClientCall`, `ServerStreamClientCall`, `BidiClientCall`, `DatagramClientCall`).

### 8.3 Built-in Services (`builtin.py`)

`install_builtins()` automatically registers the `sys.mesh.*` core services on `MeshDispatcher`:

| Service | Kind | Methods |
|---|---|---|
| `HealthService` | `sys.mesh.health/v1` | `health.check` (`UNARY`) |
| `DiscoveryService` | `sys.mesh.discovery/v1` | `discovery.describe` (`UNARY`, scope `mesh:read`) |
| `ControlService` | `sys.mesh.control/v1` | `control.drain`, `control.resume` (`UNARY`, scope `mesh:admin`) |

### 8.4 Admission, Policy & Interceptors (`admission.py`, `policy.py`, `interceptors.py`)

* **`AdmissionController`**: Thread-safe per-plane concurrency limiter (`Plane.CORE`, `Plane.RPC`, `Plane.SESSION`, `Plane.FABRIC`).
* **`RolePolicyEngine`**: Default-deny RBAC and capability/capchain authorization (`CallPolicy`).
* **`InterceptorChain`**: Runs client/server interceptors (`ClientCallInfo`, `ServerCallInfo`) around call execution.

---

## 9. Canonical Error & Status Architecture (`errors.py`)

Aegis unifies all layer status codes and errors in `libs/proto/errors.py`.

### 9.1 Wire Status Codes (`Status`)

| Code | Value | Retryability | Description |
|---|---|---|---|
| `OK` | `0` | None | Success. |
| `CANCELLED` | `1` | Idempotent Only | Operation cancelled by caller. |
| `INVALID_ARGUMENT` | `2` | Never | Malformed or invalid input. |
| `DEADLINE_EXCEEDED` | `3` | Idempotent Only | Channel or operation deadline expired. |
| `NOT_FOUND` | `4` | Never | Requested resource not found. |
| `ALREADY_EXISTS` | `5` | Never | Target resource already exists. |
| `PERMISSION_DENIED` | `6` | Never | Capability or policy denied. |
| `RESOURCE_EXHAUSTED` | `7` | Retryable | Rate limit or budget depleted. |
| `FAILED_PRECONDITION` | `8` | Never | State machine conflict. |
| `ABORTED` | `9` | Retryable | Concurrency collision or transaction abort. |
| `OUT_OF_RANGE` | `10` | Never | Offset or size out of range. |
| `UNIMPLEMENTED` | `11` | Never | Operation or feature not supported. |
| `INTERNAL` | `12` | Never | Unexpected invariant violation. |
| `UNAVAILABLE` | `13` | Retryable | Temporary service failure or node reboot. |
| `DATA_LOSS` | `14` | Never | Unrecoverable corruption. |
| `UNAUTHENTICATED` | `15` | Never | mTLS identity missing or invalid. |
| `UNSUPPORTED_MEDIA` | `16` | Never | Codec or compression format unsupported. |
| `MALFORMED` | `17` | Never | Framing or envelope parse failure. |
| `POLICY_DENIED` | `18` | Never | Governance topology check failed. |

### 9.2 Error Classification Sets

* **`RETRYABLE`**: `{RESOURCE_EXHAUSTED, ABORTED, UNAVAILABLE}`
* **`IDEMPOTENT_ONLY_RETRY`**: `{CANCELLED, DEADLINE_EXCEEDED}`

---

## 10. Verification & Testing

The proto subsystem is validated with comprehensive unit, concurrency, property-based, and security matrix tests:

```bash
# Run channel core and concurrency tests
uv run pytest tests/unit/proto/channel/test_channel_core.py -v
uv run pytest tests/unit/proto/channel/test_channel_concurrency.py -v

# Run codec limits and fuzzing tests
uv run pytest tests/unit/proto/test_codec.py -v
uv run pytest tests/unit/proto/channel/test_channel_fuzz.py -v

# Run status and canonical error mapping tests
uv run pytest tests/unit/proto/test_errors_canonical.py -v

# Run session multiplexing and port tests
uv run pytest tests/unit/proto/session/test_session.py -v
```
