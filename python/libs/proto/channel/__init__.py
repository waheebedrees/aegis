"""M1 — channel core (spec §2§3).

Public API:
    from libs.proto import Channel, ChannelHello, Mode, Status, ProtocolError
"""

from libs.proto.channel._common import (
    ChannelCredentials,
    ControlHandler,
    CredentialFactory,
    CredentialAuthenticator,
    extract_credentials,
    ChannelPolicy,
    EOF,
    _EOF,
    validate_timeout,
)

from libs.proto.channel.envelope import (
    MAX_ENVELOPE_BYTES,
    MAX_HDR_BYTES,
    MESSAGE_REGISTRY,
    MsgType,
    PREFIX_LEN,
    Terminal,
    Envelope,
    HeaderTag,
    MsgFlag,
    decode_envelope,
    ControlFrame,
    make_control_headers,
    make_credit_envelope,
    

    encode_envelope,
    make_end_headers,
)

from libs.proto.channel.fragment import (
    DEFAULT_MAX_FRAGMENTS,
    DEFAULT_MAX_MESSAGE_BYTES,
    Fragmenter,
    Message,
    Reassembler,
)
from libs.proto.channel.headers import HeaderRegistry, HeaderSpec
from libs.proto.channel.hello import (
    HELLO_REGISTRY,
    MAX_HELLO_BYTES,
    ChannelHello,
    HelloTag,
    Mode,
)
from libs.proto.channel.tlv import (
    TLV_CRITICAL,
    TLVEntry,
    decode_tlvs,
    encode_tlvs,
    make_tlv,
)


from libs.proto.channel.channel import (
    ByteStream,
    Channel,
    accept_channel,
    open_channel,
)
from libs.proto.channel.config import ChannelConfig
from libs.proto.channel.limits import Limits, limits_for, Role

__all__ = [
    "DEFAULT_MAX_FRAGMENTS",
    "DEFAULT_MAX_MESSAGE_BYTES",
    "HELLO_REGISTRY",
    "MAX_ENVELOPE_BYTES",
    "MAX_HDR_BYTES",
    "MAX_HELLO_BYTES",
    "MESSAGE_REGISTRY",
    "TLV_CRITICAL",
    "ChannelPolicy",
    "ByteStream",
    # channel
    "Channel",
    "ChannelConfig",
    "ChannelHello",
    "Terminal",
    "Envelope",
    # fragment
    "Fragmenter",
    "HeaderRegistry",
    "HeaderSpec",
    "HeaderTag",
    "HelloTag",
    "Message",
    "_EOF",
    "ControlFrame",
    "make_control_headers",
    "make_credit_envelope",
    
    # hello
    "Mode",
    "MsgFlag",
    # envelope
    "MsgType",
    "Reassembler",
    # tlv
    "TLVEntry",
    "accept_channel",
    "decode_envelope",
    "decode_tlvs",
    "encode_envelope",
    "encode_tlvs",
    "make_end_headers",
    "make_tlv",
    "open_channel",
    "EOF",
    "Role",
    "Limits",
    "limits_for",
    "ChannelCredentials",
    "ControlHandler",
    "CredentialFactory",
    "CredentialAuthenticator",
    "extract_credentials",
    "validate_timeout",
]
