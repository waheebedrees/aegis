


from dataclasses import dataclass
from typing import Final

class CodecError(ValueError):
    """Codec or schema failure. `public_message` is safe to send to a peer."""

    public_message: str = "malformed_cbor"

    def __init__(
        self,
        message: str,
        *,
        offset: int | None = None,
        path: tuple[int, ...] = (),
        tag_path: tuple[int, ...] = (),
    ) -> None:
        self.reason = message
        self.offset = offset
        self.path = path
        where = []
        if tag_path:
            where.append("path=" + "/".join(f"0x{k:x}" for k in tag_path))
        if path:
            where.append("path=" + "/".join(f"0x{k:x}" for k in path))
        if offset is not None:
            where.append(f"offset={offset}")
        suffix = f" ({', '.join(where)})" if where else ""
        super().__init__(message + suffix)


class SchemaError(CodecError):
    public_message = "schema_violation"


@dataclass(frozen=True, slots=True)
class CodecLimits:
    max_total_bytes: int = 1 << 20          # whole message
    max_value_bytes: int = 1 << 20          # one scalar value
    max_depth: int = 16                     # STRUCTURE nesting
    max_items: int = 4096                   # children in one STRUCTURE
    max_materialized_slots: int = 16384     # total Items in the tree
    max_slots: int = 16384           # values in one message

    def __post_init__(self) -> None:
        for name in self.__slots__:
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise ValueError(f"CodecLimits.{name} must be a positive int")


DEFAULT_LIMITS: Final[CodecLimits] = CodecLimits()

# For untrusted outer envelopes parsed BEFORE a signature check.
ENVELOPE_LIMITS: Final[CodecLimits] = CodecLimits(
    max_total_bytes=256 * 1024,
    max_value_bytes=128 * 1024,
    max_depth=3,
    max_items=16,
    max_materialized_slots=64,
)

# For small control frames (hello, trailers).
STRICT_LIMITS: Final[CodecLimits] = CodecLimits(
    max_total_bytes=16 * 1024,
    max_value_bytes=8 * 1024,
    max_depth=4,
    max_items=64,
    max_materialized_slots=256,
    max_slots=256,

)

def limits_for(max_bytes: int) -> CodecLimits:
    return CodecLimits(
        max_total_bytes=max_bytes,
        max_value_bytes=max_bytes,
        max_depth=DEFAULT_LIMITS.max_depth,
        max_items=DEFAULT_LIMITS.max_items,
        max_materialized_slots=DEFAULT_LIMITS.max_materialized_slots,
    )




