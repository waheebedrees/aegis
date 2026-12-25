"""In-memory NodeSpec for dev and tests.

The TOML-based NodeConfig in governance.py is the production shape.
ServiceSpec is the duck-typed stand-in — only the attributes Listener,
Dialer, and MeshClient read are populated.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import SimpleNamespace
from typing import Mapping


@dataclass(frozen=True, slots=True)
class Endpoint:
    host: str
    port: int
    spiffe_id: str


@dataclass(frozen=True, slots=True)
class ServiceSpec:
    spiffe_id: str
    host: str
    port: int
    trust_domain: str
    peers: Mapping[str, Endpoint]

    @property
    def tls(self) -> SimpleNamespace:
        return SimpleNamespace(trust_domains=frozenset({self.trust_domain}))

    def peer(self, name: str) -> Endpoint:
        return self.peers[name]

    def get_endpoint_for(self, name: str) -> Endpoint:
        return self.peers[name]