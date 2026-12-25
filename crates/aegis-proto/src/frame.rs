//! Wire v4 framing: constants, frame registry, encode/decode.
//!
//! Layout on the wire (per frame):
//!
//! ```text
//! [payload_len: u32]          HEADER_LEN = 4
//! [type: u8]
//! [flags: u16]
//! [stream_id: u32]            PROLOGUE_LEN = 11
//! [token_len: u32]
//! [token: token_len bytes]
//! [pop_len: u32]              FIXED_OVERHEAD = PROLOGUE_LEN + 4 = 15
//! [pop: pop_len bytes]
//! [body: body_len bytes]
//! ```
//!
//! `payload_len = PROLOGUE_LEN + token_len + 4 + pop_len + body_len`.

use std::collections::HashMap;
use std::sync::Arc;

use aegis_types::error::{
    Canonical, ErrorCode, MAX_ERROR_FRAME, MAX_MESSAGE, Result, WireError, decode_all, safe_text,
};
use bytes::{BufMut, Bytes, BytesMut};

/// Wire protocol version. Bumped only on incompatible changes.
pub const WIRE_VERSION: u16 = 4;
/// Bytes in the length prefix.
pub const HEADER_LEN: usize = 4;
/// Bytes in the fixed prologue (type + flags + stream_id + token_len).
pub const PROLOGUE_LEN: usize = 11;
/// Total fixed overhead per frame (prologue + pop_len).
pub const FIXED_OVERHEAD: usize = PROLOGUE_LEN + 4;

/// Maximum application payload carried by one `STREAM_DATA` frame.
pub const MAX_CHUNK_BYTES: usize = 256 * 1024;
/// Size of the per-chunk HMAC tag.
pub const STREAM_MAC_BYTES: usize = 32;
/// Maximum total frame payload (excluding the 4-byte length prefix).
pub const MAX_FRAME_BYTES: usize = FIXED_OVERHEAD + 8 + MAX_CHUNK_BYTES + STREAM_MAC_BYTES;
/// Maximum frame body (for `STREAM_DATA`).
pub const MAX_BODY_BYTES: usize = MAX_FRAME_BYTES - FIXED_OVERHEAD;

/// `OPEN_STREAM` token cap.
pub const OPEN_MAX_TOKEN: usize = 4 * 1024;
/// `OPEN_STREAM` pop cap.
pub const OPEN_MAX_POP: usize = 1024;
/// `OPEN_STREAM` body cap.
pub const OPEN_MAX_BODY: usize = 4 * 1024;
/// `SESSION_INIT` body cap.
pub const HELLO_MAX_BODY: usize = 2112;
/// `DATA` (side-channel) body cap.
pub const DATA_MAX_BODY: usize = 4 * 1024;
/// Bytes in a ping nonce.
pub const PING_NONCE_BYTES: usize = 8;

/// Maximum stream ID (`2^31 - 1`).
pub const MAX_STREAM_ID: u32 = 0x7FFF_FFFF;
/// Maximum window credit.
pub const MAX_WINDOW_CREDIT: u32 = 0x7FFF_FFFF;
/// Maximum sequence number (`2^63 - 1`).
pub const MAX_SEQ: u64 = (1u64 << 63) - 1;

/// No flags set.
pub const FLAG_NONE: u16 = 0x0000;
/// Final chunk flag.
pub const FLAG_FIN: u16 = 0x0001;
/// All flags OR'd together (currently just `FIN`).
pub const FLAG_ALL: u16 = FLAG_FIN;

fn is_printable_ascii(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| (0x20..=0x7E).contains(&b))
}

/// Wire frame types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    /// Session handshake.
    SessionInit = 0x01,
    /// Open a new stream.
    OpenStream = 0x02,
    /// Authenticated stream data chunk.
    StreamData = 0x03,
    /// Flow-control credit grant.
    WindowUpdate = 0x04,
    /// Cancel a stream.
    Cancel = 0x05,
    /// Liveness ping.
    Ping = 0x06,
    /// Liveness pong.
    Pong = 0x07,
    /// Connection close.
    Close = 0x08,
    /// Protocol error (`WireError::canonical_bytes()`).
    Error = 0x09,
    /// Application side-channel (relay metadata).
    Data = 0x0A,
}

impl FrameType {
    /// Convert to wire byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parse from wire byte.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::SessionInit),
            0x02 => Some(Self::OpenStream),
            0x03 => Some(Self::StreamData),
            0x04 => Some(Self::WindowUpdate),
            0x05 => Some(Self::Cancel),
            0x06 => Some(Self::Ping),
            0x07 => Some(Self::Pong),
            0x08 => Some(Self::Close),
            0x09 => Some(Self::Error),
            0x0A => Some(Self::Data),
            _ => None,
        }
    }
}

/// Frame validation registry.
pub struct FrameRegistry {
    specs: Arc<HashMap<u8, FrameSpec>>,
}

impl FrameRegistry {
    /// The default v4 registry.
    pub fn default_v4() -> Self {
        let specs = [
            FrameSpec {
                type_id: FrameType::SessionInit as u8,
                name: "SESSION_INIT",
                min_body: 1,
                max_body: HELLO_MAX_BODY,
                min_token: 0,
                max_token: 0,
                min_pop: 0,
                max_pop: 0,
                allowed_flags: FLAG_NONE,
                stream_id_rule: StreamIdRule::Zero,
            },
            FrameSpec {
                type_id: FrameType::Data as u8,
                name: "DATA",
                min_body: 0,
                max_body: DATA_MAX_BODY,
                min_token: 0,
                max_token: OPEN_MAX_TOKEN,
                min_pop: 0,
                max_pop: OPEN_MAX_POP,
                allowed_flags: FLAG_NONE,
                stream_id_rule: StreamIdRule::Zero,
            },
            FrameSpec {
                type_id: FrameType::OpenStream as u8,
                name: "OPEN_STREAM",
                min_body: 3,
                max_body: OPEN_MAX_BODY,
                min_token: 0,
                max_token: OPEN_MAX_TOKEN,
                min_pop: 0,
                max_pop: OPEN_MAX_POP,
                allowed_flags: FLAG_NONE,
                stream_id_rule: StreamIdRule::NonZero,
            },
            FrameSpec {
                type_id: FrameType::StreamData as u8,
                name: "STREAM_DATA",
                min_body: 8,
                max_body: 8 + MAX_CHUNK_BYTES,
                min_token: 0,
                max_token: 0,
                min_pop: STREAM_MAC_BYTES,
                max_pop: STREAM_MAC_BYTES,
                allowed_flags: FLAG_FIN,
                stream_id_rule: StreamIdRule::NonZero,
            },
            FrameSpec {
                type_id: FrameType::WindowUpdate as u8,
                name: "WINDOW_UPDATE",
                min_body: 4,
                max_body: 4,
                min_token: 0,
                max_token: 0,
                min_pop: 0,
                max_pop: 0,
                allowed_flags: FLAG_NONE,
                stream_id_rule: StreamIdRule::NonZero,
            },
            FrameSpec {
                type_id: FrameType::Cancel as u8,
                name: "CANCEL",
                min_body: 0,
                max_body: MAX_MESSAGE,
                min_token: 0,
                max_token: 0,
                min_pop: 0,
                max_pop: 0,
                allowed_flags: FLAG_NONE,
                stream_id_rule: StreamIdRule::NonZero,
            },
            FrameSpec {
                type_id: FrameType::Ping as u8,
                name: "PING",
                min_body: PING_NONCE_BYTES,
                max_body: PING_NONCE_BYTES,
                min_token: 0,
                max_token: 0,
                min_pop: 0,
                max_pop: 0,
                allowed_flags: FLAG_NONE,
                stream_id_rule: StreamIdRule::Zero,
            },
            FrameSpec {
                type_id: FrameType::Pong as u8,
                name: "PONG",
                min_body: PING_NONCE_BYTES,
                max_body: PING_NONCE_BYTES,
                min_token: 0,
                max_token: 0,
                min_pop: 0,
                max_pop: 0,
                allowed_flags: FLAG_NONE,
                stream_id_rule: StreamIdRule::Zero,
            },
            FrameSpec {
                type_id: FrameType::Close as u8,
                name: "CLOSE",
                min_body: 0,
                max_body: MAX_MESSAGE,
                min_token: 0,
                max_token: 0,
                min_pop: 0,
                max_pop: 0,
                allowed_flags: FLAG_NONE,
                stream_id_rule: StreamIdRule::Zero,
            },
            FrameSpec {
                type_id: FrameType::Error as u8,
                name: "ERROR",
                min_body: 0,
                max_body: MAX_ERROR_FRAME,
                min_token: 0,
                max_token: 0,
                min_pop: 0,
                max_pop: 0,
                allowed_flags: FLAG_NONE,
                stream_id_rule: StreamIdRule::Zero,
            },
        ];
        let mut map = HashMap::with_capacity(specs.len());
        for s in specs {
            map.insert(s.type_id, s);
        }
        Self {
            specs: Arc::new(map),
        }
    }

    /// Look up a spec by wire type.
    pub fn require(&self, ty: u8) -> Result<&FrameSpec> {
        self.specs
            .get(&ty)
            .ok_or_else(|| WireError::code_raw(ErrorCode::UNKNOWN_FRAME_TYPE, u32::from(ty)))
    }
}

/// Decoded or outgoing wire frame.
#[derive(Debug, Clone)]
pub struct Frame {
    /// Frame type.
    pub ty: u8,
    /// Stream ID (`0` for connection-level frames).
    pub stream_id: u32,
    /// Frame body.
    pub body: Bytes,
    /// Frame flags (only `FLAG_FIN` is currently defined).
    pub flags: u16,
    /// Per-frame token (`OPEN_STREAM` / `DATA`).
    pub token: Bytes,
    /// Per-frame pop / MAC (`STREAM_DATA` carries the HMAC).
    pub pop: Bytes,
}

impl Frame {
    /// Total bytes on the wire *after* the 4-byte length prefix.
    pub fn payload_len(&self) -> usize {
        FIXED_OVERHEAD
            .saturating_add(self.token.len())
            .saturating_add(self.pop.len())
            .saturating_add(self.body.len())
    }
}

/// Rule for the `stream_id` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamIdRule {
    /// Must be `0`.
    Zero,
    /// Must be non-zero (and `<= MAX_STREAM_ID`).
    NonZero,
}

/// Per-type validation spec.
#[derive(Debug, Clone)]
pub struct FrameSpec {
    /// Wire type.
    pub type_id: u8,
    /// Human name (for error messages only; never on the wire).
    pub name: &'static str,
    /// Minimum body length.
    pub min_body: usize,
    /// Maximum body length.
    pub max_body: usize,
    /// Minimum token length.
    pub min_token: usize,
    /// Maximum token length.
    pub max_token: usize,
    /// Minimum pop length.
    pub min_pop: usize,
    /// Maximum pop length.
    pub max_pop: usize,
    /// Allowed flag bits.
    pub allowed_flags: u16,
    /// Stream ID rule.
    pub stream_id_rule: StreamIdRule,
}

impl FrameSpec {
    /// Validate frame header fields against this spec.
    pub fn validate_header(
        &self,
        flags: u16,
        stream_id: u32,
        token_len: usize,
        payload_len: usize,
    ) -> Result<()> {
        if stream_id > MAX_STREAM_ID {
            return Err(WireError::msg(ErrorCode::BAD_STREAM_ID, self.name));
        }
        match self.stream_id_rule {
            StreamIdRule::Zero if stream_id != 0 => {
                return Err(WireError::msg(ErrorCode::BAD_STREAM_ID, self.name));
            }
            StreamIdRule::NonZero if stream_id == 0 => {
                return Err(WireError::msg(ErrorCode::BAD_STREAM_ID, self.name));
            }
            _ => {}
        }

        if flags & !self.allowed_flags != 0 {
            return Err(WireError::msg(ErrorCode::BAD_FLAGS, self.name));
        }
        if token_len < self.min_token || token_len > self.max_token {
            return Err(WireError::msg(ErrorCode::BAD_TOKEN_LENGTH, self.name));
        }

        let base = FIXED_OVERHEAD.saturating_add(token_len);
        let min_p = base
            .saturating_add(self.min_pop)
            .saturating_add(self.min_body);
        let max_p = base
            .saturating_add(self.max_pop)
            .saturating_add(self.max_body);
        if payload_len < min_p || payload_len > max_p {
            return Err(WireError::msg(ErrorCode::BAD_PAYLOAD_LENGTH, self.name));
        }
        Ok(())
    }

    /// Validate a complete frame against this spec.
    pub fn validate(&self, f: &Frame) -> Result<()> {
        if f.ty != self.type_id {
            return Err(WireError::code_raw(
                ErrorCode::UNKNOWN_FRAME_TYPE,
                u32::from(f.ty),
            ));
        }
        self.validate_header(f.flags, f.stream_id, f.token.len(), f.payload_len())?;
        if f.pop.len() < self.min_pop || f.pop.len() > self.max_pop {
            return Err(WireError::msg(ErrorCode::BAD_POP_LENGTH, self.name));
        }
        if f.body.len() < self.min_body || f.body.len() > self.max_body {
            return Err(WireError::msg(ErrorCode::BAD_BODY_LENGTH, self.name));
        }
        Ok(())
    }
}

/// Encode a frame into wire bytes.
pub fn encode_frame(frame: &Frame, registry: &FrameRegistry) -> Result<Bytes> {
    registry.require(frame.ty)?.validate(frame)?;
    let payload_len = frame.payload_len();
    if payload_len > MAX_FRAME_BYTES {
        return Err(WireError::length(
            ErrorCode::BAD_FRAME_LENGTH,
            payload_len as u64,
            MAX_FRAME_BYTES as u64,
        ));
    }

    let payload_len_u32 = u32::try_from(payload_len).map_err(|_| {
        WireError::length(
            ErrorCode::BAD_FRAME_LENGTH,
            payload_len as u64,
            u64::from(u32::MAX),
        )
    })?;
    let token_len_u32 = u32::try_from(frame.token.len()).map_err(|_| {
        WireError::length(
            ErrorCode::BAD_TOKEN_LENGTH,
            frame.token.len() as u64,
            u64::from(u32::MAX),
        )
    })?;
    let pop_len_u32 = u32::try_from(frame.pop.len()).map_err(|_| {
        WireError::length(
            ErrorCode::BAD_POP_LENGTH,
            frame.pop.len() as u64,
            u64::from(u32::MAX),
        )
    })?;

    let mut buf = BytesMut::with_capacity(HEADER_LEN.saturating_add(payload_len));
    buf.put_u32(payload_len_u32);
    buf.put_u8(frame.ty);
    buf.put_u16(frame.flags);
    buf.put_u32(frame.stream_id);
    buf.put_u32(token_len_u32);
    buf.extend_from_slice(&frame.token);
    buf.put_u32(pop_len_u32);
    buf.extend_from_slice(&frame.pop);
    buf.extend_from_slice(&frame.body);
    Ok(buf.freeze())
}

/// Decode a complete frame from a byte slice.
pub fn decode_frame(raw: &[u8], registry: &FrameRegistry) -> Result<Frame> {
    if raw.len() < HEADER_LEN.saturating_add(FIXED_OVERHEAD) {
        return Err(WireError::bare(ErrorCode::TRUNCATED));
    }
    let len_arr: [u8; 4] = raw
        .get(0..4)
        .ok_or_else(|| WireError::bare(ErrorCode::TRUNCATED))?
        .try_into()
        .map_err(|_| WireError::bare(ErrorCode::TRUNCATED))?;
    let payload_len = usize::try_from(u32::from_be_bytes(len_arr))
        .map_err(|_| WireError::bare(ErrorCode::BAD_PAYLOAD_LENGTH))?;

    if !(FIXED_OVERHEAD..=MAX_FRAME_BYTES).contains(&payload_len) {
        return Err(WireError::length(
            ErrorCode::BAD_PAYLOAD_LENGTH,
            payload_len as u64,
            MAX_FRAME_BYTES as u64,
        ));
    }
    if raw.len() != HEADER_LEN.saturating_add(payload_len) {
        return Err(WireError::bare(ErrorCode::BAD_FRAME_LENGTH));
    }

    let prologue = raw
        .get(HEADER_LEN..HEADER_LEN.saturating_add(PROLOGUE_LEN))
        .ok_or_else(|| WireError::bare(ErrorCode::TRUNCATED))?;
    let ty = *prologue
        .first()
        .ok_or_else(|| WireError::bare(ErrorCode::TRUNCATED))?;
    let flags_arr: [u8; 2] = prologue
        .get(1..3)
        .ok_or_else(|| WireError::bare(ErrorCode::TRUNCATED))?
        .try_into()
        .map_err(|_| WireError::bare(ErrorCode::TRUNCATED))?;
    let sid_arr: [u8; 4] = prologue
        .get(3..7)
        .ok_or_else(|| WireError::bare(ErrorCode::TRUNCATED))?
        .try_into()
        .map_err(|_| WireError::bare(ErrorCode::TRUNCATED))?;
    let tok_arr: [u8; 4] = prologue
        .get(7..11)
        .ok_or_else(|| WireError::bare(ErrorCode::TRUNCATED))?
        .try_into()
        .map_err(|_| WireError::bare(ErrorCode::TRUNCATED))?;

    let flags = u16::from_be_bytes(flags_arr);
    let stream_id = u32::from_be_bytes(sid_arr);
    let token_len = usize::try_from(u32::from_be_bytes(tok_arr))
        .map_err(|_| WireError::bare(ErrorCode::BAD_TOKEN_LENGTH))?;

    let spec = registry.require(ty)?;
    spec.validate_header(flags, stream_id, token_len, payload_len)?;

    let tail_slice = raw
        .get(HEADER_LEN.saturating_add(PROLOGUE_LEN)..)
        .ok_or_else(|| WireError::bare(ErrorCode::TRUNCATED))?;
    decode_tail(
        ty,
        flags,
        stream_id,
        token_len,
        payload_len,
        Bytes::copy_from_slice(tail_slice),
        spec,
    )
}

/// Decode a frame from a prologue + owned tail (the transport's zero-copy path).
pub fn decode_tail(
    ty: u8,
    flags: u16,
    stream_id: u32,
    token_len: usize,
    payload_len: usize,
    tail: Bytes,
    spec: &FrameSpec,
) -> Result<Frame> {
    if tail.len() != payload_len.saturating_sub(PROLOGUE_LEN) {
        return Err(WireError::bare(ErrorCode::BAD_FRAME_LENGTH));
    }
    let pop_start = token_len
        .checked_add(4)
        .ok_or_else(|| WireError::msg(ErrorCode::TRUNCATED_TOKEN, spec.name))?;
    if tail.len() < pop_start {
        return Err(WireError::msg(ErrorCode::TRUNCATED_TOKEN, spec.name));
    }

    let pop_arr: [u8; 4] = tail
        .get(token_len..pop_start)
        .ok_or_else(|| WireError::msg(ErrorCode::TRUNCATED_TOKEN, spec.name))?
        .try_into()
        .map_err(|_| WireError::msg(ErrorCode::TRUNCATED_TOKEN, spec.name))?;
    let pop_len = usize::try_from(u32::from_be_bytes(pop_arr))
        .map_err(|_| WireError::msg(ErrorCode::BAD_POP_LENGTH, spec.name))?;

    if pop_len < spec.min_pop || pop_len > spec.max_pop {
        return Err(WireError::msg(ErrorCode::BAD_POP_LENGTH, spec.name));
    }

    let pop_end = pop_start
        .checked_add(pop_len)
        .ok_or_else(|| WireError::msg(ErrorCode::TRUNCATED, spec.name))?;
    if pop_end > tail.len() {
        return Err(WireError::msg(ErrorCode::TRUNCATED, spec.name));
    }

    Ok(Frame {
        ty,
        stream_id,
        flags,
        token: tail.slice(..token_len),
        pop: tail.slice(pop_start..pop_end),
        body: tail.slice(pop_end..),
    })
}

/// Build a `SESSION_INIT` frame.
pub fn make_session_init(body: Bytes) -> Frame {
    Frame {
        ty: FrameType::SessionInit as u8,
        stream_id: 0,
        flags: FLAG_NONE,
        token: Bytes::new(),
        pop: Bytes::new(),
        body,
    }
}

/// Build an application `DATA` side-channel frame (`stream_id = 0`).
pub fn make_data(token: Bytes, pop: Bytes, body: Bytes) -> Frame {
    Frame {
        ty: FrameType::Data as u8,
        stream_id: 0,
        flags: FLAG_NONE,
        token,
        pop,
        body,
    }
}

/// Build a `CANCEL` frame.
pub fn make_cancel(stream_id: u32, reason: &str) -> Frame {
    Frame {
        ty: FrameType::Cancel as u8,
        stream_id,
        flags: FLAG_NONE,
        token: Bytes::new(),
        pop: Bytes::new(),
        body: Bytes::from(safe_text(reason, MAX_MESSAGE)),
    }
}

/// Build a `CLOSE` frame.
pub fn make_close(reason: &str) -> Frame {
    Frame {
        ty: FrameType::Close as u8,
        stream_id: 0,
        flags: FLAG_NONE,
        token: Bytes::new(),
        pop: Bytes::new(),
        body: Bytes::from(safe_text(reason, MAX_MESSAGE)),
    }
}

/// Build a `PING` frame with the given nonce.
pub fn make_ping(nonce: [u8; PING_NONCE_BYTES]) -> Frame {
    Frame {
        ty: FrameType::Ping as u8,
        stream_id: 0,
        flags: FLAG_NONE,
        token: Bytes::new(),
        pop: Bytes::new(),
        body: Bytes::copy_from_slice(&nonce),
    }
}

/// Build a `PONG` frame with the given nonce.
pub fn make_pong(nonce: [u8; PING_NONCE_BYTES]) -> Frame {
    Frame {
        ty: FrameType::Pong as u8,
        stream_id: 0,
        flags: FLAG_NONE,
        token: Bytes::new(),
        pop: Bytes::new(),
        body: Bytes::copy_from_slice(&nonce),
    }
}

/// Build an `OPEN_STREAM` frame. Validates `kind` and the body size cap.
pub fn make_open_stream(
    stream_id: u32,
    kind: &str,
    payload: Bytes,
    token: Bytes,
    pop: Bytes,
) -> Result<Frame> {
    if stream_id == 0 || stream_id > MAX_STREAM_ID {
        return Err(WireError::stream(ErrorCode::BAD_STREAM_ID, stream_id));
    }
    if kind.is_empty() || kind.len() > 64 || kind.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err(WireError::msg(ErrorCode::BAD_KIND, safe_text(kind, 64)));
    }
    let body_len = 2usize
        .saturating_add(kind.len())
        .saturating_add(payload.len());
    if body_len > OPEN_MAX_BODY {
        return Err(WireError::length(
            ErrorCode::OPEN_TOO_LARGE,
            body_len as u64,
            OPEN_MAX_BODY as u64,
        ));
    }
    if token.len() > OPEN_MAX_TOKEN || pop.len() > OPEN_MAX_POP {
        return Err(WireError::msg(
            ErrorCode::OPEN_TOO_LARGE,
            "token or pop exceeds spec",
        ));
    }
    let kind_len_u16 = u16::try_from(kind.len())
        .map_err(|_| WireError::msg(ErrorCode::BAD_KIND, "kind too long"))?;
    let mut body = BytesMut::with_capacity(body_len);
    body.put_u16(kind_len_u16);
    body.extend_from_slice(kind.as_bytes());
    body.extend_from_slice(&payload);
    Ok(Frame {
        ty: FrameType::OpenStream as u8,
        stream_id,
        flags: FLAG_NONE,
        token,
        pop,
        body: body.freeze(),
    })
}

/// Parse an `OPEN_STREAM` body into `(kind, payload)`.
pub fn parse_open_stream_body(body: &Bytes) -> Result<(String, Bytes)> {
    if body.len() < 3 || body.len() > OPEN_MAX_BODY {
        return Err(WireError::bare(ErrorCode::TRUNCATED));
    }
    let kind_arr: [u8; 2] = body
        .get(0..2)
        .ok_or_else(|| WireError::bare(ErrorCode::TRUNCATED))?
        .try_into()
        .map_err(|_| WireError::bare(ErrorCode::TRUNCATED))?;
    let kind_len = usize::from(u16::from_be_bytes(kind_arr));
    let kind_end = 2usize
        .checked_add(kind_len)
        .ok_or_else(|| WireError::bare(ErrorCode::BAD_KIND))?;
    if !(1..=64).contains(&kind_len) || kind_end > body.len() {
        return Err(WireError::bare(ErrorCode::BAD_KIND));
    }
    let raw_kind = body
        .get(2..kind_end)
        .ok_or_else(|| WireError::bare(ErrorCode::BAD_KIND))?;
    if raw_kind.iter().any(|&b| b <= 0x20 || b >= 0x7F) {
        return Err(WireError::bare(ErrorCode::BAD_KIND));
    }
    let kind = std::str::from_utf8(raw_kind)
        .map_err(|_| WireError::bare(ErrorCode::BAD_KIND))?
        .to_owned();
    Ok((kind, body.slice(kind_end..)))
}

/// Decoded `STREAM_DATA` body.
#[derive(Debug, Clone)]
pub struct StreamChunk {
    /// Stream ID.
    pub stream_id: u32,
    /// Monotonic sequence number.
    pub seq: u64,
    /// Application payload.
    pub data: Bytes,
    /// 32-byte HMAC tag.
    pub mac: Bytes,
    /// `FLAG_FIN` present?
    pub fin: bool,
}

/// Build a `STREAM_DATA` frame.
pub fn make_stream_data(
    stream_id: u32,
    seq: u64,
    data: &Bytes,
    mac: [u8; STREAM_MAC_BYTES],
    fin: bool,
) -> Result<Frame> {
    if stream_id == 0 || stream_id > MAX_STREAM_ID {
        return Err(WireError::stream(ErrorCode::BAD_STREAM_ID, stream_id));
    }
    if seq > MAX_SEQ {
        return Err(WireError::msg(ErrorCode::BAD_SEQUENCE, seq.to_string()));
    }
    if data.len() > MAX_CHUNK_BYTES {
        return Err(WireError::length(
            ErrorCode::BAD_CHUNK,
            data.len() as u64,
            MAX_CHUNK_BYTES as u64,
        ));
    }
    if data.is_empty() && !fin {
        return Err(WireError::msg(ErrorCode::BAD_CHUNK, "empty non-FIN chunk"));
    }
    let mut body = BytesMut::with_capacity(8usize.saturating_add(data.len()));
    body.put_u64(seq);
    body.extend_from_slice(data);
    Ok(Frame {
        ty: FrameType::StreamData as u8,
        stream_id,
        flags: if fin { FLAG_FIN } else { FLAG_NONE },
        token: Bytes::new(),
        pop: Bytes::copy_from_slice(&mac),
        body: body.freeze(),
    })
}

/// Parse a `STREAM_DATA` frame body.
pub fn parse_stream_data(frame: &Frame) -> Result<StreamChunk> {
    if frame.ty != FrameType::StreamData as u8 || frame.body.len() < 8 {
        return Err(WireError::bare(ErrorCode::BAD_CHUNK));
    }
    let seq_arr: [u8; 8] = frame
        .body
        .get(0..8)
        .ok_or_else(|| WireError::bare(ErrorCode::BAD_CHUNK))?
        .try_into()
        .map_err(|_| WireError::bare(ErrorCode::BAD_CHUNK))?;
    let seq = u64::from_be_bytes(seq_arr);
    if seq > MAX_SEQ {
        return Err(WireError::msg(ErrorCode::BAD_SEQUENCE, seq.to_string()));
    }
    let data = frame.body.slice(8..);
    let fin = (frame.flags & FLAG_FIN) != 0;
    if data.is_empty() && !fin {
        return Err(WireError::msg(ErrorCode::BAD_CHUNK, "empty non-FIN chunk"));
    }
    Ok(StreamChunk {
        stream_id: frame.stream_id,
        seq,
        data,
        mac: frame.pop.clone(),
        fin,
    })
}

/// Build a `WINDOW_UPDATE` frame. `credits` must be in `1..=MAX_WINDOW_CREDIT`.
pub fn make_window_update(stream_id: u32, credits: u32) -> Result<Frame> {
    if stream_id == 0 || stream_id > MAX_STREAM_ID {
        return Err(WireError::stream(ErrorCode::BAD_STREAM_ID, stream_id));
    }
    if credits == 0 || credits > MAX_WINDOW_CREDIT {
        return Err(WireError::msg(ErrorCode::BAD_CREDIT, credits.to_string()));
    }
    Ok(Frame {
        ty: FrameType::WindowUpdate as u8,
        stream_id,
        flags: FLAG_NONE,
        token: Bytes::new(),
        pop: Bytes::new(),
        body: Bytes::copy_from_slice(&credits.to_be_bytes()),
    })
}

/// Parse a `WINDOW_UPDATE` frame into `(stream_id, credits)`.
pub fn parse_window_update(frame: &Frame) -> Result<(u32, u32)> {
    if frame.body.len() != 4 {
        return Err(WireError::bare(ErrorCode::BAD_CREDIT));
    }
    let credits_arr: [u8; 4] = frame
        .body
        .get(0..4)
        .ok_or_else(|| WireError::bare(ErrorCode::BAD_CREDIT))?
        .try_into()
        .map_err(|_| WireError::bare(ErrorCode::BAD_CREDIT))?;
    let credits = u32::from_be_bytes(credits_arr);
    if credits == 0 || credits > MAX_WINDOW_CREDIT {
        return Err(WireError::msg(ErrorCode::BAD_CREDIT, credits.to_string()));
    }
    Ok((frame.stream_id, credits))
}

/// Build an `ERROR` frame from a canonical [`WireError`].
pub fn make_error(err: &WireError) -> Frame {
    Frame {
        ty: FrameType::Error as u8,
        stream_id: 0,
        flags: FLAG_NONE,
        token: Bytes::new(),
        pop: Bytes::new(),
        body: Bytes::from(err.canonical_bytes()),
    }
}

/// Parse an `ERROR` frame body into a [`WireError`].
pub fn parse_error_body(body: &[u8]) -> Result<WireError> {
    if body.len() > MAX_ERROR_FRAME {
        return Err(WireError::length(
            ErrorCode::BAD_BODY_LENGTH,
            body.len() as u64,
            MAX_ERROR_FRAME as u64,
        ));
    }
    decode_all::<WireError>(body).map_err(WireError::from)
}

/// Parse a `CANCEL` / `CLOSE` reason body.
pub fn parse_reason(body: &[u8]) -> Result<String> {
    if body.len() > MAX_MESSAGE || !is_printable_ascii(body) {
        return Err(WireError::bare(ErrorCode::BAD_REASON));
    }
    std::str::from_utf8(body)
        .map(ToOwned::to_owned)
        .map_err(|_| WireError::bare(ErrorCode::BAD_REASON))
}
