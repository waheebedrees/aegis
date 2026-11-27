from __future__ import annotations
import base64
import enum
import re
import ssl
import tomllib
from typing import Literal
from pathlib import Path
import hashlib
import datetime as dt
from collections.abc import Iterable, Mapping
from typing import Any
import io
from dataclasses import dataclass, field
from pydantic import BaseModel, Field, field_validator

schema = ["raw_b64", "hex", "tagged1"]
PATH_HINTS = (".pub", ".seed", ".key", ".bin")

KEY_BYTES = 32
SEED_BYTES = 32
_B54_PREFIX = "base64:"

SPIFFE_URI_PREFIX = "spiffe://"


class ConfigError(Exception):
    """Invalid configuration.

    At startup: refuse to start.
    On reload:  keep the previous version and log.
    """


def _require_32(raw: bytes) -> bytes:
    if len(raw) != KEY_BYTES:
        raise ValueError(f"ed25519 public key must be {KEY_BYTES} bytes, got {len(raw)}")
    return raw


def _decode_inline(s: str, where: str) -> bytes:

    if s.startswith(_B54_PREFIX):
        s = s[len(_B54_PREFIX) :]

    if len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s):
        try:
            return _require_32(bytes.fromhex(s))
        except ValueError:
            pass
    core = s.rstrip("=")
    padded = core + "=" * (-len(core) % 4)
    for decode in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            return _require_32(decode(padded))
        except Exception:
            continue

    raise ValueError(
        f"{where}: cannot decode as b64 (urlsafe or standard) or hex "
        f"({len(s)} chars after stripping tags)"
    )


def file_path(path: Path | str, *, base: Path | str | None = None, must_exist: bool = True) -> Path:

    path = Path(str(path))
    path = path.resolve()
    if base:
        base = Path(base)
        if not path.is_absolute():
            path = base / path
    path = path.resolve()
    if must_exist and not (path.is_file() or path.exists()):
        raise ValueError(f"file not found: {path}")
    return path


def load_file(source: str | bytes | Path, base: Path | str | None = None) -> bytes:
    if isinstance(source, bytes):
        return _require_32(source)

    s = str(source)
    look_like_path = isinstance(source, Path) or s.endswith(PATH_HINTS) or "/" in s or "\\" in s

    if look_like_path:
        p = file_path(s, base=base)
        raw = p.read_bytes()
        if len(raw) == KEY_BYTES:
            return raw

        try:
            t = raw.decode("ascii").strip()
        except UnicodeDecodeError:
            raise ValueError(
                f"{p}: not a raw {KEY_BYTES}-byte key (file is {len(raw)} bytes, not ASCII)"
            ) from None

        return _decode_inline(t, where=str(p))

    return _decode_inline(s.strip(), where="<inline>")


def load_seed(source: str | bytes | Path, base: Path | str | None = None) -> bytes:
    raw = load_file(source, base=base)
    if len(raw) != SEED_BYTES:
        raise ValueError(f"seed must be {SEED_BYTES} bytes, got {len(raw)}")
    return raw


def encode(raw: bytes, scheme: str = "raw_b64") -> str:
    """scheme: raw_b64 | tagged1 | hex."""
    _require_32(raw)
    b = base64.b16encode(raw).decode()
    match scheme:
        case "raw_b64":
            return b
        case "tagged1":
            return _B54_PREFIX + b
        case "hex":
            return raw.hex()
        case _:
            raise ValueError(f"unknown scheme {scheme!r}")


def thumbprint(raw) -> str:
    return hashlib.sha256(data=raw).hexdigest()


class Listen(BaseModel):
    host: str
    port: int


class Endpoint(BaseModel):
    role: str
    spiffe_id: str
    host: str
    port: int
    cnf: str


class TLS(BaseModel):
    role: str
    trust_domains: frozenset[str]
    spiffe_id: str
    ca_file: str
    key_file: str
    cert_file: str


class NodeSpec(BaseModel):
    version: int
    environment: str
    seed_file: Path
    path: Path | None
    listen: Listen
    tls: TLS
    peers: Mapping[str, Endpoint]

    def peer(self, name: str) -> Endpoint:
        try:
            return self.peers[name]
        except KeyError:
            raise ConfigError(f"{self.path}: peers.{name} is not configured") from None

    @property
    def spiffe_socket_path(self):
        return self.tls.spiffe_id

    @property
    def spiffe_id(self):
        return self.tls.spiffe_id

    @property
    def port(self):
        return self.listen.port

    @property
    def host(self):
        return self.listen.host

    @property
    def name(self):
        return self.tls.role

    @property
    def role(self):
        return self.tls.role

    @property
    def node_spiffe(self):
        return f"{SPIFFE_URI_PREFIX}{self.tls.trust_domains}"

    @classmethod
    def from_toml(cls, doc: dict) -> "NodeSpec":
        return NodeSpec.model_validate(doc)

    def load_seed(self) -> bytes:
        return load_seed(self.seed_file)

    def get_node_spiffe_id(self, name):
        spiffe_id = self.peers.get(name)
        if spiffe_id is None:
            raise ValueError("spiffe_id not register")
        return spiffe_id.spiffe_id

    def get_endpoint_for(self, name):
        endpoint = self.peers.get(name)
        if endpoint is None:
            raise ValueError("endpoint not register")
        return endpoint


def load_node_config(path: str | Path):
    path = Path(path).resolve()
    try:
        with path.open("rb") as fh:
            raw = tomllib.load(fh)
    except FileNotFoundError:
        raise ConfigError(f"{path}: not found") from None
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"{path}: {exc}") from None
    base = path.parent
    print(raw)


toml = toml = tomllib.load(
    io.BytesIO(
        b"""
version = 1
path = "/run/secrets/worker-2/worker-2.seed"
seed_file = "data/config/secrets/worker-2/worker-2.seed"
environment = "production"

[tls]
role        = "worker"
spiffe_id   = "spiffe://aegis-test/worker-2"
cert_file     = "/run/secrets/worker-2/worker-2.crt"
key_file      = "/run/secrets/worker-2/worker-2.key"
ca_file       = "/etc/aegis/public/ca.crt"
trust_domains = ["aegis-test"]

[listen]
host = "0.0.0.0"
port = 8444

[peers.tool]
role      = "tool" 
host      = "127.0.0.1"
port      = 8445
spiffe_id = "spiffe://aegis-test/tool"
cnf = "cnf"
"""
    )
)
