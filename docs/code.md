
# AEGIS Wire Error Contract (`aegis-types`)

Every error across the AEGIS protocol stack is represented by a single canonical type: **`WireError { code, detail }`**.

Error codes are frozen `u32` values—they are **never reused, renumbered, or renamed**. New codes may be added additively; unknown codes received from newer peers safely round-trip via `ErrorCode::unknown(raw)` with untrusted details discarded.

---

## 1. Wire Format & Bounds

On the wire, `WireError::canonical_bytes()` is transmitted as the body of a `FrameType::Error` frame (`0x09`).

| Constant | Value | Purpose |
| :--- | :--- | :--- |
| `MAX_MESSAGE` | `128` bytes | Maximum length of any peer-supplied message or resource string. |
| `MIN_ERROR_FRAME` | `59` bytes | Minimum canonical encoded size of a `WireError`. |
| `MAX_ERROR_FRAME` | `512` bytes | Maximum canonical encoded size of a `WireError`. |

### Sanitization
All free-form strings (`ErrorDetail::Message` and `ErrorDetail::Resource`) are automatically bounded to `MAX_MESSAGE` bytes and sanitized using **`safe_text()`**, which lossily maps any character outside printable ASCII (`0x20..=0x7E`), quotes (`"`), or backslashes (`\`) to `_`.

---

## 2. Derived Classification (Single Source of Truth)

Callers do **not** track scope, retryability, or layer flags manually. All three are derived directly from `ErrorCode`:

### `Layer` (High Byte of `ErrorCode`)
| Prefix | Layer | Scope |
| :--- | :--- | :--- |
| `0x01xx` – `0x02xx` | `Layer::Framing` | Frame encode/decode and transport I/O |
| `0x03xx` | `Layer::Tls` | TLS handshake, certificates, exporters |
| `0x04xx` | `Layer::Identity` | SPIFFE identity, keys, cert reload |
| `0x05xx` | `Layer::Handshake` | Wire `SESSION_INIT` / `HELLO` handshake |
| `0x06xx` | `Layer::Stream` | Stream state, flow control, sequence numbers |
| `0x07xx` | `Layer::Connection` | Connection lifecycle, timeouts, rate limits |
| `0x08xx` | `Layer::Local` | Local config, clock, programmer errors |
| `0x09xx` | `Layer::Protocol` | Wire-level payload/operation issues |
| `0x0Axx` | `Layer::Authority` | Grants, delegation, PoP, replay protection |
| `0x0Bxx` | `Layer::Aegis` | Application-level outcomes |
| `0x0Cxx` | `Layer::Idempotency` | Idempotency conflict / in-flight checks |
| Other | `Layer::Unknown` | Unrecognized code (fails closed) |

### `Severity` & `RetryAdvice`
| Severity | `RetryAdvice` | Required Caller Action |
| :--- | :--- | :--- |
| `Fatal` | `DoNotRetry` | Connection is dead. Tear down and reconnect. *(Default for unknown codes.)* |
| `Terminal` | `DoNotRetry` | Stream/request is dead; connection stays alive. Do not retry this request. |
| `Transient` | `RetryWithBackoff` | Retry with backoff **only if** the operation is idempotent. |
| `Recoverable` | `RetryAfterAction` | Caller must change state first (e.g., refresh grant, re-enroll, obtain approval). |

---

## 3. Constructing `WireError`

Use the constructor that best matches the available context:

| Constructor | Example | Use Case |
| :--- | :--- | :--- |
| `WireError::bare(code)` | `WireError::bare(ErrorCode::TRUNCATED)` | Error with no additional detail. |
| `WireError::msg(code, s)` | `WireError::msg(ErrorCode::BAD_CONFIG, "missing CA")` | Short human-readable context (sanitized & bounded). |
| `WireError::stream(code, sid)` | `WireError::stream(ErrorCode::UNKNOWN_STREAM, sid)` | Stream-specific failures. |
| `WireError::seq(code, sid, exp, got)` | `WireError::seq(ErrorCode::BAD_SEQUENCE, sid, 5, 7)` | Sequence number mismatches. |
| `WireError::length(code, act, max)` | `WireError::length(ErrorCode::BAD_FRAME_LENGTH, n, max)` | Size/length bound violations. |
| `WireError::version(code, ours, theirs)` | `WireError::version(ErrorCode::VERSION_MISMATCH, 4, 3)` | Protocol version negotiation mismatches. |
| `WireError::grant(code, id)` | `WireError::grant(ErrorCode::GRANT_EXPIRED, grant_id)` | Grant/delegation errors (`[u8; 16]`). |
| `WireError::resource(code, name)` | `WireError::resource(ErrorCode::DENIED, "file:/etc/shadow")` | Capability selector or resource path errors. |
| `WireError::code_raw(code, raw)` | `WireError::code_raw(ErrorCode::UNKNOWN_FRAME_TYPE, ty)` | Unrecognized numeric code from a peer. |

---

## 4. Handling Errors Across Layers

### Standard Return Type
Use the workspace alias exported by `aegis-types`:
```rust
use aegis_types::error::{ErrorCode, Result, WireError};

fn validate_stream(stream_id: u32) -> Result<()> {
    if stream_id == 0 {
        return Err(WireError::stream(ErrorCode::BAD_STREAM_ID, stream_id));
    }
    Ok(())
}

```

### Automatic Conversions

`WireError` implements `From<std::io::Error>` and `From<DecodeError>`, so `?` works directly with I/O and canonical decoding calls.

### Branching on Severity & Retry

```rust
use aegis_types::error::{RetryAdvice, Severity};

match err.severity() {
    Severity::Fatal => close_connection(),
    Severity::Terminal => reset_stream(),
    Severity::Recoverable => refresh_authority_state(),
    Severity::Transient => {
        if is_idempotent && matches!(err.retry(), RetryAdvice::RetryWithBackoff) {
            schedule_backoff_retry();
        }
    }
}

```

### Sending & Receiving `ERROR` Frames

```rust
// Sending
let frame = make_error(&err);

// Receiving
let err = parse_error_body(&frame.body)?;

```

---

## 5. Frozen `ErrorCode` Registry

### `0x01xx` — Framing

| Code | Name | Severity |
| --- | --- | --- |
| `0x0101` | `BAD_FRAME_LENGTH` | Terminal |
| `0x0102` | `UNKNOWN_FRAME_TYPE` | Terminal |
| `0x0103` | `BAD_STREAM_ID` | Terminal |
| `0x0104` | `BAD_FLAGS` | Terminal |
| `0x0105` | `BAD_TOKEN_LENGTH` | Terminal |
| `0x0106` | `BAD_POP_LENGTH` | Terminal |
| `0x0107` | `BAD_BODY_LENGTH` | Terminal |
| `0x0108` | `BAD_PAYLOAD_LENGTH` | Terminal |
| `0x0109` | `BAD_KIND` | Terminal |
| `0x010A` | `OPEN_TOO_LARGE` | Terminal |
| `0x010B` | `BAD_CHUNK` | Terminal |
| `0x010C` | `BAD_CREDIT` | Terminal |
| `0x010D` | `BAD_REASON` | Terminal |

### `0x02xx` — Framing I/O

| Code | Name | Severity |
| --- | --- | --- |
| `0x0201` | `TRUNCATED` | Transient |
| `0x0202` | `TRUNCATED_TOKEN` | Transient |
| `0x0203` | `FRAME_TIMEOUT` | Transient |
| `0x0204` | `IDLE_TIMEOUT` | Transient |
| `0x0205` | `READ_TIMEOUT` | Transient |
| `0x0206` | `WRITE_TIMEOUT` | Transient |

### `0x03xx` — TLS

| Code | Name | Severity |
| --- | --- | --- |
| `0x0301` | `TLS_HANDSHAKE` | Fatal |
| `0x0302` | `TLS_TIMEOUT` | Fatal |
| `0x0303` | `TLS_POLICY` | Fatal |
| `0x0304` | `TLS_CONFIG` | Fatal |
| `0x0305` | `TLS_NAME` | Fatal |
| `0x0306` | `CERTIFICATE` | Fatal |
| `0x0307` | `CERT_EXPIRED` | Fatal |
| `0x0308` | `CERT_NOT_YET_VALID` | Fatal |
| `0x0309` | `CERT_WRONG_EKU` | Fatal |
| `0x030A` | `CERT_MULTIPLE_SAN` | Fatal |
| `0x030B` | `EXPORTER` | Fatal |

### `0x04xx` — Identity

| Code | Name | Severity |
| --- | --- | --- |
| `0x0401` | `SPIFFE_INVALID` | Fatal |
| `0x0402` | `PEER_ID_MISMATCH` | Fatal |
| `0x0403` | `IDENTITY_POLICY` | Fatal |
| `0x0404` | `LOCAL_ID_MISMATCH` | Fatal |
| `0x0405` | `PRIVATE_KEY` | Fatal |
| `0x0406` | `CA_EMPTY` | Fatal |
| `0x0407` | `CA_TRUST_FAILED` | Fatal |
| `0x0408` | `CERT_RELOAD_FAILED` | Fatal |

### `0x05xx` — Handshake

| Code | Name | Severity |
| --- | --- | --- |
| `0x0501` | `BAD_HELLO` | Fatal |
| `0x0502` | `VERSION_MISMATCH` | Fatal |
| `0x0503` | `HANDSHAKE_EOF` | Fatal |
| `0x0504` | `HANDSHAKE_TIMEOUT` | Fatal |
| `0x0505` | `DUPLICATE_HELLO` | Fatal |
| `0x0506` | `UNEXPECTED_OPEN` | Fatal |
| `0x0507` | `OVERLOADED` | Transient |

### `0x06xx` — Stream

| Code | Name | Severity |
| --- | --- | --- |
| `0x0601` | `UNKNOWN_STREAM` | Terminal |
| `0x0602` | `STREAM_CLOSED` | Terminal |
| `0x0603` | `STREAM_LIMIT` | Terminal |
| `0x0604` | `STREAM_ID_EXHAUSTED` | Terminal |
| `0x0605` | `SEQ_EXHAUSTED` | Terminal |
| `0x0606` | `COUNTER_EXHAUSTED` | Terminal |
| `0x0607` | `BAD_SEQUENCE` | Terminal |
| `0x0608` | `FLOW_CONTROL` | Terminal |
| `0x0609` | `CREDIT_OVERRUN` | Terminal |
| `0x060A` | `SEND_BUSY` | Transient |
| `0x060B` | `MAC_MISMATCH` | Fatal |
| `0x060C` | `RESET` | Terminal |

### `0x07xx` — Connection

| Code | Name | Severity |
| --- | --- | --- |
| `0x0701` | `PEER_CLOSE` | Fatal |
| `0x0702` | `PEER_ERROR` | Fatal |
| `0x0703` | `PEER_EOF` | Fatal |
| `0x0704` | `WRITER_EXITED` | Fatal |
| `0x0705` | `CONNECTION_CLOSED` | Fatal |
| `0x0706` | `CONNECT_TIMEOUT` | Transient |
| `0x0707` | `SERVER_CLOSED` | Fatal |
| `0x0708` | `RATE_LIMIT` | Transient |
| `0x0709` | `PING_TIMEOUT` | Fatal |
| `0x070A` | `UNSOLICITED_PONG` | Transient |
| `0x070B` | `BACKPRESSURE` | Transient |

### `0x08xx` — Local

| Code | Name | Severity |
| --- | --- | --- |
| `0x0801` | `LOCAL_ACCOUNTING` | Fatal |
| `0x0802` | `LOCAL_DISPATCH` | Fatal |
| `0x0803` | `CLOCK` | Fatal |
| `0x0804` | `BAD_CONFIG` | Fatal |
| `0x0805` | `BAD_ADMISSION` | Fatal |
| `0x0806` | `BAD_TIMEOUT` | Fatal |

### `0x09xx` — Protocol

| Code | Name | Severity |
| --- | --- | --- |
| `0x0901` | `PAYLOAD_INVALID` | Terminal |
| `0x0902` | `UNKNOWN_OPERATION` | Terminal |
| `0x0903` | `UNKNOWN_MESSAGE_KIND` | Terminal |

### `0x0Axx` — Authority

| Code | Name | Severity |
| --- | --- | --- |
| `0x0A01` | `GRANT_REVOKED` | Recoverable |
| `0x0A02` | `GRANT_EXPIRED` | Recoverable |
| `0x0A03` | `GRANT_NOT_YET_VALID` | Recoverable |
| `0x0A04` | `GRANT_NOT_ACCEPTED` | Recoverable |
| `0x0A05` | `GRANT_DEPTH_EXCEEDED` | Terminal |
| `0x0A06` | `GRANT_WORKFLOW_MISMATCH` | Terminal |
| `0x0A07` | `GRANT_CAPABILITY_EXCEEDED` | Terminal |
| `0x0A08` | `GRANT_LABEL_EXCEEDED` | Terminal |
| `0x0A09` | `EPOCH_STALE` | Recoverable |
| `0x0A0A` | `SIGNATURE_INVALID` | Recoverable |
| `0x0A0B` | `POP_INVALID` | Recoverable |
| `0x0A0C` | `CHANNEL_BINDING_MISMATCH` | Recoverable |
| `0x0A0D` | `REPLAY` | Recoverable |
| `0x0A0E` | `INPUT_DIGEST_MISMATCH` | Terminal |
| `0x0A0F` | `RECEIPT_INVALID` | Recoverable |
| `0x0A10` | `NOT_ENROLLED` | Recoverable |
| `0x0A11` | `OPERATOR_UNAUTHORIZED` | Recoverable |

### `0x0Bxx` — Aegis (Application)

| Code | Name | Severity |
| --- | --- | --- |
| `0x0B01` | `DENIED` | Terminal |
| `0x0B02` | `NEEDS_APPROVAL` | Recoverable |
| `0x0B03` | `BUDGET_EXCEEDED` | Terminal |
| `0x0B04` | `UNAVAILABLE` | Transient |
| `0x0B05` | `UNKNOWN_OUTCOME` | Transient |
| `0x0B06` | `AEGIS_TIMEOUT` | Transient |
| `0x0B07` | `INVALID` | Terminal |
| `0x0B08` | `BUSY` | Transient |
| `0x0B09` | `CONFLICT` | Transient |
| `0x0B0A` | `NO_TASK` | Terminal |
| `0x0B0B` | `CLOSED` | Terminal |
| `0x0B0C` | `AMBIGUOUS_ENDPOINT` | Recoverable |
| `0x0B0D` | `ERASED` | Terminal |
| `0x0B0E` | `UNABLE_TO_SATISFY_RECALL` | Recoverable |
| `0x0B0F` | `VERSION_MISMATCH_AEGIS` | Recoverable |
| `0x0B10` | `PROFILE_DEGRADED` | Recoverable |

### `0x0Cxx` — Idempotency

| Code | Name | Severity |
| --- | --- | --- |
| `0x0C01` | `IDEMPOTENCY_CONFLICT` | Terminal |
| `0x0C02` | `IDEMPOTENCY_IN_FLIGHT` | Transient |


Here is a practical guide you can append to that Markdown documentation showing **how to use `WireError` and `ErrorCode` in real code** across your AEGIS layers.

---

## 6. How to Use `WireError` in Practice

### 1. In Library Crates (`aegis-types`, `aegis-proto`, `aegis-stream`, etc.)
Import `Result`, `WireError`, and `ErrorCode` from `aegis_types::error`. Return `Err(...)` with the most specific constructor:

```rust
use aegis_types::error::{ErrorCode, Result, WireError};

pub fn open_stream(stream_id: u32, payload_len: usize, max_len: usize) -> Result<()> {
    // Stream-scoped error
    if stream_id == 0 {
        return Err(WireError::stream(ErrorCode::BAD_STREAM_ID, stream_id));
    }

    // Length/size violation
    if payload_len > max_len {
        return Err(WireError::length(
            ErrorCode::OPEN_TOO_LARGE,
            payload_len as u64,
            max_len as u64,
        ));
    }

    Ok(())
}

```

### 2. Automatic Conversion with `?`

`WireError` implements `From<std::io::Error>` and `From<DecodeError>`, so you can propagate both directly:

```rust
use std::io::Read;
use aegis_types::error::{Result, WireError, decode_all};

pub fn read_and_decode<T: aegis_types::error::Decode>(
    reader: &mut impl Read,
    buf: &mut [u8],
) -> Result<T> {
    let n = reader.read(buf)?; // io::Error -> WireError automatically
    let slice = buf.get(..n).ok_or_else(|| WireError::bare(aegis_types::error::ErrorCode::TRUNCATED))?;
    let msg = decode_all::<T>(slice)?; // DecodeError -> WireError automatically
    Ok(msg)
}

```

### 3. Authority & Capability Checks (`aegis-capchain`, `aegis-channel-authz`)

Attach the grant ID or resource selector so logs and callers know *which* grant or resource failed:

```rust
use aegis_types::error::{ErrorCode, Result, WireError};

pub fn check_grant(grant_id: [u8; 16], expired: bool, resource: &str, allowed: bool) -> Result<()> {
    if expired {
        return Err(WireError::grant(ErrorCode::GRANT_EXPIRED, grant_id));
    }
    if !allowed {
        return Err(WireError::resource(ErrorCode::DENIED, resource));
    }
    Ok(())
}

```

### 4. Handling Errors by Severity & Retry Advice

Never match on string messages. Branch on `err.severity()` and `err.retry()`:

```rust
use aegis_types::error::{RetryAdvice, Severity, WireError};

pub fn handle_error(err: &WireError, is_idempotent: bool) {
    match err.severity() {
        Severity::Fatal => {
            // Connection is dead (e.g., TLS_HANDSHAKE, MAC_MISMATCH)
            log::error!("fatal connection error: {err}");
            // close_connection();
        }
        Severity::Terminal => {
            // Request/stream failed; connection stays alive (e.g., DENIED, BAD_STREAM_ID)
            log::warn!("terminal request error: {err}");
            // reset_stream();
        }
        Severity::Recoverable => {
            // Caller must change state first (e.g., GRANT_EXPIRED, NEEDS_APPROVAL)
            log::info!("recoverable error: {err}");
            // refresh_grant_and_retry();
        }
        Severity::Transient => {
            if is_idempotent && matches!(err.retry(), RetryAdvice::RetryWithBackoff) {
                log::info!("transient error, retrying: {err}");
                // schedule_backoff_retry();
            }
        }
    }
}

```

### 5. Sending & Receiving `ERROR` Frames on the Wire

Use the framing helpers in `aegis-proto` / `aegis-stream` to serialize and parse `WireError` safely:

```rust
// Sender side:
let err = WireError::seq(ErrorCode::BAD_SEQUENCE, 4, 10, 12);
let frame = make_error(&err);
// encode_frame(&frame, &registry)?;

// Receiver side:
let received_err = parse_error_body(&frame.body)?;
println!("peer reported: {received_err}");
// Output: BAD_SEQUENCE (0x0607): sid=4 expected=10 got=12

```

### 6. Handling Unknown Error Codes from Newer Peers

Unknown `u32` codes do **not** crash decoding:

* `decode` preserves the raw `ErrorCode(raw)`.
* Untrusted `detail` bytes are discarded and replaced with `"unknown error code"`.
* `err.name()` returns `"UNKNOWN"`, `err.layer()` returns `Layer::Unknown`, and `err.severity()` fails closed to **`Severity::Fatal`**.




