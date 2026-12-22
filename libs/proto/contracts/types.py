from typing import Any, Protocol, TypeVar, runtime_checkable, Final, Generic, TypeAlias

@runtime_checkable
class PayloadStruct(Protocol):
    """Contract-layer view of a wire payload — TTLVStruct or CBOR Struct."""
    @classmethod
    def struct_spec(cls) -> Any: ...
    @classmethod
    def schema_digest(cls) -> bytes: ...


    @classmethod
    def content_type(cls) -> str: ...    
         
    def encode(self, *, limits: Any = ...) -> bytes: ...
    @classmethod
    def decode(cls, raw: bytes | bytearray | memoryview, *, limits: Any = ...) -> Any: ...

Req= TypeVar("Req", bound=PayloadStruct)
Res = TypeVar("Res", bound=PayloadStruct)
