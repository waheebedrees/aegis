"""M1 — channel core (spec §2§3).

Public API:
    from libs.proto import Channel, ChannelHello, Mode, Status, ProtocolError
"""

from libs.proto.channel import (
    ByteStream,
    Channel,
    ChannelConfig,
    accept_channel,
    open_channel,
)
from libs.proto.codec import (
    CBOR,
    DEFAULT_CODECS,
    JSON,
    OCTET_STREAM,
    Codec,
    JsonCodec,
    RawCodec,
)
from libs.proto.envelope import (
    MAX_ENVELOPE_BYTES,
    MAX_HDR_BYTES,
    MESSAGE_REGISTRY,
    PREFIX_LEN,
    EndFrame,
    Envelope,
    HeaderTag,
    MsgFlag,
    decode_envelope,
    encode_envelope,
    make_end_headers,
)
from libs.proto.errors import (
    IDEMPOTENT_ONLY_RETRY,
    RETRYABLE,
    ChannelError,
    ProtocolError,
    RemoteError,
    Status,
    malformed,
    to_channel_error,
)
from libs.proto.fragment import (
    DEFAULT_MAX_FRAGMENTS,
    DEFAULT_MAX_MESSAGE_BYTES,
    Fragmenter,
    Message,
    Reassembler,
)
from libs.proto.headers import HeaderRegistry, HeaderSpec
from libs.proto.hello import (
    HELLO_REGISTRY,
    MAX_HELLO_BYTES,
    ChannelHello,
    HelloTag,
    Mode,
)
from libs.proto.tlv import (
    TLV_CRITICAL,
    MsgType,
    TLVEntry,
    decode_tlvs,
    encode_tlvs,
    make_tlv,
)

__all__ = [
    "CBOR",
    "DEFAULT_CODECS",
    "DEFAULT_MAX_FRAGMENTS",
    "DEFAULT_MAX_MESSAGE_BYTES",
    "HELLO_REGISTRY",
    "IDEMPOTENT_ONLY_RETRY",
    "JSON",
    "MAX_ENVELOPE_BYTES",
    "MAX_HDR_BYTES",
    "MAX_HELLO_BYTES",
    "MESSAGE_REGISTRY",
    "OCTET_STREAM",
    "PREFIX_LEN",
    "RETRYABLE",
    "TLV_CRITICAL",
    "ByteStream",
    # channel
    "Channel",
    "ChannelConfig",
    "ChannelError",
    "ChannelHello",
    # codec
    "Codec",
    "EndFrame",
    "Envelope",
    # fragment
    "Fragmenter",
    "HeaderRegistry",
    "HeaderSpec",
    "HeaderTag",
    "HelloTag",
    "JsonCodec",
    "Message",
    # hello
    "Mode",
    "MsgFlag",
    # envelope
    "MsgType",
    "ProtocolError",
    "RawCodec",
    "Reassembler",
    "RemoteError",
    # status
    "Status",
    # tlv
    "TLVEntry",
    "accept_channel",
    "decode_envelope",
    "decode_tlvs",
    "encode_envelope",
    "encode_tlvs",
    "make_end_headers",
    "make_tlv",
    "malformed",
    "open_channel",
    "to_channel_error",
]
