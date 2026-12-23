
<div align="center">

```
    _    _____ ____ ___ ____  
   / \  | ____/ ___|_ _/ ___| 
  / _ \ |  _|| |  _ | |\___ \ 
 / ___ \| |__| |_| || | ___) |
/_/   \_\_____\____|___|____/ 

```

[![Python Version](https://img.shields.io/badge/python-3.11%2B-blue.svg?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Security Architecture](https://img.shields.io/badge/Zero--Trust-SPIFFE%2FSPIRE-00C7B7.svg?style=for-the-badge)](https://spiffe.io/)
[![Cryptography](https://img.shields.io/badge/Crypto-Ed25519%20%7C%20TLS%201.3-9cf.svg?style=for-the-badge)](https://tools.ietf.org/html/rfc8446)
[![Code Style](https://img.shields.io/badge/code%20style-ruff-000000.svg?style=for-the-badge)](https://github.com/astral-sh/ruff)
[![Type Checker](https://img.shields.io/badge/types-mypy%20strict-blue.svg?style=for-the-badge)](https://mypy.readthedocs.io/)
[![Package Manager](https://img.shields.io/badge/managed%20by-uv-DE5FE9.svg?style=for-the-badge)](https://github.com/astral-sh/uv)

**A Cryptographic, Zero-Trust Capability & Attested Transport Fabric for Autonomous Multi-Agent Networks**

</div>


Aegis is a security-focused communication fabric for distributed workloads. It combines workload identity, mutually authenticated transport, cryptographic capabilities, and typed communication protocols to make service-to-service interactions verifiable and constrained.

Instead of relying exclusively on ambient credentials and broad service permissions, Aegis establishes explicit authority for individual interactions — with cryptographic identity, attenuated delegation, and channel-bound proof of possession.

---

## Contents

- [Why Aegis](#why-aegis)
- [Design Principles](#design-principles)
- [What Aegis Provides](#what-aegis-provides)
- [Architecture](#architecture)
- [How It Works](#how-it-works)
- [Core Components](#core-components)
- [Security Model](#security-model)
- [Quick Start](#quick-start)
- [API Overview](#api-overview)
- [Protocol Design](#protocol-design)
- [Testing and Verification](#testing-and-verification)
- [Project Structure](#project-structure)
- [Specifications](#specifications)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

---

## Why Aegis?

Distributed AI systems introduce a difficult security problem.

An orchestrator delegates work to a worker. The worker invokes tools, communicates with other services, and potentially delegates additional work. Every interaction introduces another security boundary.

Traditional service authentication establishes that a workload is allowed to connect. It does not necessarily establish that a particular operation, requested by that workload, is authorized within the context and limits of the original delegation.

Consider the following problems:

| Problem | Security concern |
|---|---|
| Excessive authority | A compromised workload may inherit permissions broader than its actual task requires. |
| Unrestricted delegation | A downstream agent may receive authority that exceeds the authority of its parent. |
| Credential theft | An extracted bearer credential may be reused outside its intended connection. |
| Replay | A captured authorization proof may be presented again. |
| Resource exhaustion | A workload may consume resources beyond its allocated budget. |
| Confused deputy | A service may execute an operation without adequately validating the caller's identity and authority. |
| Incomplete evidence | Reconstructing who authorized an operation can require correlating logs from multiple services. |

Aegis addresses these concerns through a combination of cryptographic identity, capability-based authorization, secure transport, and protocol-level enforcement.

The central idea is simple:

> A workload should not receive more authority than it needs, and every delegated operation should remain verifiable against the authority from which it originated.

## Design Principles

Aegis is built around several architectural principles.

### 1. Identity is not authority

Authentication answers:

**Who is communicating with me?**

Authorization answers:

**What is this workload allowed to do?**

Aegis keeps these responsibilities distinct.

SPIFFE/SPIRE provides workload identity. Capchain provides constrained authority. The communication layers enforce the relationship between the authenticated peer and the presented authority.

### 2. Authority should be explicit

Services should not depend on broad ambient credentials when an operation can instead carry explicit, verifiable authority.

Aegis uses cryptographic capability chains to represent delegated permissions.

### 3. Delegation must narrow authority

A child capability must never exceed the authority of its parent.

Delegation is constrained by scope, audience, budget, expiration, and delegation depth.

### 4. Connections are security contexts

Aegis binds proof of possession to the TLS connection using exporter-derived channel binding material.

This makes authorization proofs specific to the connection in which they are presented.

### 5. Failure should be explicit

Protocol parsing, identity verification, authorization, resource limits, and lifecycle transitions are designed around bounded behavior and fail-closed enforcement.

### 6. Protocol boundaries matter

Identity, transport, channels, authorization, and RPC have separate responsibilities.

This separation makes the system easier to reason about, test, and extend.

---

## What Aegis Provides

| Capability | Description |
|---|---|
| Workload identity | SPIFFE/SPIRE integration and X.509-SVID lifecycle management. |
| Mutual authentication | TLS 1.3 with workload identity verification. |
| Session transport | Multiplexed sessions and bidirectional streams. |
| Cryptographic authorization | Ed25519 capability chains with constrained delegation. |
| Proof of possession | Channel-bound authorization proofs. |
| Resource governance | Budget limits, admission control, and transactional accounting. |
| Typed communication | Explicit service and method contracts. |
| RPC runtime | Unary, streaming, cancellation, deadlines, and idempotency. |
| Wire codecs | Bounded serialization and strict input validation. |
| Audit evidence | Hash-chained authorization evidence. |
| Identity rotation | Session replacement and draining around credential rotation. |

Aegis is designed to compose with existing infrastructure rather than replace workload identity systems, databases, or service orchestration platforms.

---

## Architecture

Aegis separates security and communication responsibilities into layers.

```text
┌──────────────────────────────────────────────────────────────┐
│ L7  APPLICATION                                               │
│                                                              │
│     Orchestrator │ Workers │ LLM Gateways │ Tool Services    │
├──────────────────────────────────────────────────────────────┤
│ L6  RPC RUNTIME                                               │
│                                                              │
│     MeshClient │ MeshDispatcher │ ServiceRegistry             │
│     SessionPool │ Admission │ Retry │ Circuit Breaker         │
├──────────────────────────────────────────────────────────────┤
│ L5  CHANNEL                                                   │
│                                                              │
│     ChannelHello │ Envelopes │ Modes │ Fragmentation          │
│     DuplexPump │ Credit │ Deadlines │ Cancellation            │
├──────────────────────────────────────────────────────────────┤
│ L4  TRANSPORT                                                 │
│                                                              │
│     Sessions │ Multiplexed Streams │ Flow Control             │
│     TLS 1.3 │ Key Exporters │ Stream Authentication           │
├──────────────────────────────────────────────────────────────┤
│ L3  CAPABILITY & ADMISSION                                    │
│                                                              │
│     Capchain │ Ed25519 │ PoP │ Budget Ledger │ Evidence       │
├──────────────────────────────────────────────────────────────┤
│ L2  WIRE CODECS                                                │
│                                                              │
│     TTLV │ CBOR │ JSON │ Bounded Parsing                       │
├──────────────────────────────────────────────────────────────┤
│ L1  IDENTITY & ATTESTATION                                    │
│                                                              │
│     SPIFFE │ SPIRE │ X.509-SVID │ Identity Rotation            │
└──────────────────────────────────────────────────────────────┘
```

Each layer has a defined responsibility:

- **L1 — Identity:** Establishes workload identity and manages credential lifecycle.
- **L2 — Codecs:** Provides bounded, validated serialization and deserialization.
- **L3 — Authorization:** Represents and verifies delegated authority.
- **L4 — Transport:** Establishes authenticated sessions and multiplexed streams.
- **L5 — Channel:** Provides message exchange, flow control, and channel lifecycle semantics.
- **L6 — RPC:** Provides typed service invocation and runtime policies.
- **L7 — Application:** Implements application-specific services and workloads.

### Architectural boundaries

The core networking responsibilities are intentionally separated:

| Component | Responsibility |
|---|---|
| `Listener` | Accept connections and establish server-side sessions. |
| `Dialer` | Establish client-side connections and sessions. |
| `Session` | Manage multiplexed streams and transport lifecycle. |
| `SessionPool` | Reuse sessions, replace stale sessions, and coordinate draining. |
| `Channel` | Provide channel-level message semantics. |
| `DuplexPump` | Compose channel operations with background reading, writing, and credential lifecycle tasks. |
| `MeshClient` | Initiate typed RPC calls. |
| `MeshDispatcher` | Dispatch incoming RPC calls to registered services. |

These components do not collapse into one networking abstraction. Each owns a specific part of the lifecycle.

---

## How It Works

A typical interaction between distributed workloads follows this sequence.

```mermaid
sequenceDiagram
    autonumber
    participant W as Worker
    participant S as SPIRE Workload API
    participant G as Gateway
    participant L as Authorization Ledger
    participant T as Tool Service

    W->>S: Request X.509-SVID
    S-->>W: Workload identity

    W->>G: TLS 1.3 mutual authentication
    G-->>W: Authenticated session

    W->>G: Capability chain + PoP
    G->>G: Verify capability chain
    G->>G: Verify SPIFFE identity and holder
    G->>G: Verify channel binding and nonce
    G->>G: Evaluate authorization policy
    G->>L: Reserve authorized budget
    L-->>G: Reservation confirmed
    G->>L: Append authorization evidence
    G->>T: Execute authorized operation
    T-->>G: Operation result
    G->>L: Settle resource usage
    G-->>W: Return response
```

The important distinction is that an authenticated connection does not automatically authorize every operation over that connection.

The authorization decision considers the presented capability, its holder, its audience, its scope, and the connection context.

### Identity rotation

Workload identities are temporary credentials. Aegis treats their rotation as a connection lifecycle event.

```mermaid
sequenceDiagram
    participant W as Worker
    participant O as Old Session
    participant N as New Session
    participant G as Gateway

    W->>W: Receive updated SVID
    W->>N: Establish new TLS session
    N->>G: Authenticate with updated identity
    G-->>N: Session established
    Note over W,G: New traffic uses the replacement session
    W->>O: Stop assigning new work
    O->>O: Drain active streams
    O->>G: Close old session
```

The intended lifecycle is:

1. The identity subsystem observes a new SVID.
2. New connections use the updated identity.
3. A replacement session is established.
4. The session pool directs new work to the replacement.
5. The previous session drains active streams and closes.

This separates identity rotation from active application operations.

---

## Core Components

### 1. Capchain — Cryptographic Capability Delegation

Location: `libs/capchain/`

Capchain represents delegated authority as an append-only cryptographic chain.

A capability can constrain:

- Holder identity.
- Audience.
- Authorized tools.
- Resource budget.
- Expiration.
- Delegation depth.
- Proof-of-possession requirements.

The defining property is attenuation: delegation can narrow authority, but cannot expand it.

Conceptually:

```text
scope(child)  ⊆ scope(parent)
budget(child) ≤ budget(parent)
ttl(child)    ≤ remaining lifetime(parent)
depth(child)  = depth(parent) - 1
```

A child capability is verified against its parent chain. Widening a constraint causes verification failure.

#### Proof of Possession

In `KEY_BOUND` mode, the capability is associated with a holder's public key.

The holder signs a proof containing:

- A protocol-specific context.
- The capability-chain hash.
- TLS exporter-derived channel binding.
- A fresh, single-use nonce.

This prevents a captured proof from being reused on a different TLS session, assuming the nonce store and verification process enforce the required replay protections.

#### Storage architecture

Capchain separates operational replay state from transactional accounting:

| Store | Responsibility |
|---|---|
| Redis | Nonce tracking, replay protection, and revocation state. |
| PostgreSQL | Budget reservations, settlement, and authorization evidence. |

Relevant implementation:

- `libs/capchain/capchain.py`
- `libs/capchain/gateway.py`
- `libs/capchain/checkpoint.py`

### 2. Identity — SPIFFE/SPIRE Integration

Location: `libs/agentid/`

Aegis integrates with the SPIRE Workload API to obtain workload identity and manage X.509-SVID lifecycle updates.

The identity subsystem provides:

- Workload identity bootstrap.
- X.509-SVID retrieval.
- Identity snapshots.
- Rotation notifications.
- TLS credential updates.
- Peer identity verification.

Aegis uses SPIFFE URI SANs to identify authenticated workloads.

The trust domain and allowed workload identities are part of the identity verification configuration.

### 3. TLS and Transport

Location: `libs/proto/tls/` and `libs/proto/stream/`

The transport layer establishes authenticated sessions using TLS 1.3 and mutual certificate authentication.

It provides:

- Authenticated peer connections.
- TLS exporter-derived key material.
- Directional key separation.
- Multiplexed streams.
- Byte-level flow control.
- Keepalive mechanisms.
- Stream cancellation.
- Session lifecycle management.

Exporter-derived material is separated into independent directional and binding contexts using HKDF-SHA256.

This prevents a key intended for one direction or purpose from being reused for another.

### 4. Channels and DuplexPump

Location: `libs/proto/channel/`

Channels provide message-oriented communication over multiplexed streams.

A channel declares its communication mode:

| Mode | Initiator | Acceptor | Typical use |
|---|---|---|---|
| `UNARY` | One message | One message | Request/response |
| `CLIENT_STREAM` | Multiple messages | One message | Uploads and ingestion |
| `SERVER_STREAM` | One message | Multiple messages | Results and subscriptions |
| `BIDI` | Multiple messages | Multiple messages | Interactive agent communication |
| `DATAGRAM` | Multiple messages | No DATA messages | One-way reliable stream |

`DuplexPump` is a composition layer around `Channel`. It provides an application-facing interface for sending, receiving, flow control, and credential refresh.

It does not replace the underlying channel protocol.

### 5. Typed RPC Runtime

Location: `libs/proto/rpc/`

The RPC runtime builds typed service communication on top of the transport and channel layers.

Its responsibilities include:

- Method contracts.
- Service registration.
- Client-side invocation.
- Server-side dispatch.
- Deadlines and cancellation.
- Retry policies.
- Circuit breakers.
- Idempotency.
- Admission control.
- Interceptors.
- Built-in control services.

The goal is to make the security and communication contracts explicit rather than hiding them behind an unrestricted request/response abstraction.

### 6. Bounded Wire Codecs

Location: `libs/proto/codecs/`

Aegis uses bounded codecs to control the resource cost of decoding untrusted input.

The implementation includes:

- TTLV.
- CBOR.
- JSON.
- Strict field and length limits.
- Recursion and item-count limits.
- Validation of encoded structures.
- Rejection of malformed and non-finite values.

Codec limits are intended to be enforced before unbounded application-level processing.

---

## Security Model

Aegis assumes that distributed communication occurs across potentially hostile network environments.

Its design considers:

| Threat | Intended protection |
|---|---|
| Passive network interception | TLS 1.3 encryption. |
| Active network manipulation | Mutual TLS and authenticated transport. |
| Workload impersonation | SPIFFE identity verification. |
| Capability theft | Key-bound proof of possession. |
| Cross-session proof replay | TLS exporter channel binding. |
| Same-session replay | Single-use nonce enforcement. |
| Delegation escalation | Cryptographic attenuation. |
| Excessive resource consumption | Budget limits and admission control. |
| Unauthorized tool invocation | Explicit capability scope and authorization checks. |
| Protocol resource exhaustion | Bounded framing and codec limits. |
| Incomplete authorization history | Hash-chained evidence records. |

### Trust assumptions

Aegis does not eliminate the need for secure infrastructure.

Its security depends on:

- Correct SPIRE server and agent configuration.
- Protection of workload and authority private keys.
- Correct trust-domain configuration.
- Secure governance-bundle distribution.
- Correct nonce and revocation storage behavior.
- Correct transactional budget accounting.
- Application handlers enforcing their intended business semantics.

A compromised workload may still act maliciously within the authority it possesses. Aegis aims to constrain that authority and make authorization decisions verifiable.

It does not claim to prevent every consequence of a compromised process, host, or trusted authority.

---

## API Overview

### Prerequisites

- **Python 3.13+**
- **uv** — [install](https://github.com/astral-sh/uv) (`curl -LsSf https://astral.sh/uv/install.sh | sh`)
- **Docker + Docker Compose** (for the SPIRE cluster)
- Linux, macOS, or Windows WSL2

### 1. Install

```bash
git clone https://github.com/waheebedrees/aegis.git
cd aegis
uv sync
```

### 2. Environment

```bash
cp .env.example .env
```

Edit `.env` with your Postgres / Redis credentials and trust domain:

```env
REDIS_PASSWORD=aegis_super_secret_redis_pass
POSTGRES_USER=capchain
POSTGRES_PASSWORD=aegis_super_secret_pg_pass
POSTGRES_DB=capchain
TRUST_DOMAIN=spire.lab.acme
```

### 3. Bootstrap Governance

Aegis ships a CLI (`aegis`) for trust bootstrap. Everything is declarative, validated at compile time, and signed offline.

```bash
# 1) Generate Ed25519 keypairs (authority, issuer, enrollment, agent keys)
uv run aegis gen-keys --dir keys --agents node-2

# 2) Initialize governance
uv run aegis init \
    --issuer-key     keys/issuer.pub \
    --issuer-spiffe  spiffe://spire.lab.acme/orchestrator \
    --enrollment-key keys/enrollment.pub \
    --not-before     2026-01-01T00:00:00Z \
    --expires-at     2026-04-01T00:00:00Z \
    --out            config/governance.toml

# 3) Pricing (microcredits per tool call)
uv run aegis add-pricing --tool compute:execute --base 1000
uv run aegis add-pricing --tool database:query  --base 500

# 4) Delegation edges
uv run aegis add-edge \
    --parent spiffe://spire.lab.acme/orchestrator \
    --child  spiffe://spire.lab.acme/worker \
    --max-ttl 3600 \
    --max-children 4 \
    --ceiling-tools "compute:execute,database:query" \
    --ceiling-budget 5000000 \
    --ceiling-audience spiffe://spire.lab.acme/gateway

# 5) Initial issuance policy
uv run aegis add-issuance \
    --holder spiffe://spire.lab.acme/worker \
    --ttl 600 \
    --max-depth 2 \
    --model key_bound \
    --scope-tools "compute:execute,database:query" \
    --scope-budget 1000000 \
    --scope-audience spiffe://spire.lab.acme/gateway

# 6) Validate and sign
uv run aegis validate
uv run aegis sign --key keys/authority.seed --out config/governance.bundle
```

The signed bundle is loaded by every node. Because it's signed by an offline authority key and digested deterministically, all nodes agree on policy without coordination.

### 4. Run the Cluster

```bash
make certs        # generate SPIRE node attestation certs (x509pop)
make volume       # initialize volumes
make up           # bring up SPIRE server, agent, Postgres, Redis, workloads
make status       # check attested agents
make entries      # list registration entries
```

At this point:

- **SPIRE server** is issuing X.509-SVIDs to each workload
- **SPIRE agent** has completed x509pop node attestation and is serving the Workload API
- **Orchestrator** and **worker** have loaded their SVIDs, established mTLS, and can exchange RPCs

### 5. Send Your First RPC

```python
from agent_contracts import WORKER_RUN_V1, WorkerTaskReq
from agentid.identity import bootstrap
from libs.proto.net import DialerConfig
from libs.proto.rpc import MeshClient

async def demo():
    boot = await bootstrap(watch=True)
    client = MeshClient(spec, dialer_config=DialerConfig(ssl_context=boot.ssl.client))

    res = await client.call_unary(
        "worker",
        kind="aegis.worker/v1",
        contract=WORKER_RUN_V1,
        request=WorkerTaskReq(task_id="t-1", payload="hello"),
    )
    print(res)
```

Watch the logs: you'll see `session up peer=spiffe://spire.lab.acme/worker`, the task request, the response, and continuous SVID rotation every 60s — with **zero failed calls**.

---

## 📖 API Reference

### Identity Layer

```python
from agentid.identity import bootstrap, IdentitySnapshot

boot = await bootstrap(watch=True, socket_path="unix:///run/spire/sockets/agent.sock")

boot.spiffe_id                       # "spiffe://spire.lab.acme/orchestrator"
boot.identity.current                # IdentitySnapshot
boot.identity.current.credential_id  # "x509-sha256:..."
boot.identity.current.bundle_digest  # "sha256:..."
boot.identity.current.remain         # float seconds until expiry

boot.ssl.server                      # ssl.SSLContext (mutated on rotation)
boot.ssl.client                      # ssl.SSLContext (mutated on rotation)

boot.identity.subscribe(callback)    # call fn(snapshot) on each rotation
await boot.stop()
```

### Capability Chains

```python
import libs.capchain.capchain as cc

# Issue a root token (offline / authority)
root = cc.issue_root(
    issuer_key, issuer_id, holder_id,
    model=cc.Model.KEY_BOUND,
    cnf_pub=holder_public_key,
    audience="spiffe://acme/gateway",
    tools=["compute:execute", "database:query"],
    budget_micros=1_000_000,
    ttl_seconds=3600,
    max_depth=3,
)

# Attenuate (sub-delegate with narrower authority)
child = cc.attenuate(
    parent_token=root, parent_key=holder_key,
    new_holder="spiffe://acme/subworker",
    cnf_pub=subworker_public_key,
    tools=["database:query"],
    budget_micros=100_000,
    ttl_seconds=300,
)

# Verify (gateway side)
try:
    grant = cc.verify_chain(
        token=child,
        now=int(time.time()),
        expected_audience="spiffe://acme/gateway",
    )
except cc.RejectError as e:
    print(e.code, e.detail)         # POLICY_DENIED / SIGNATURE_INVALID / etc.
```

### Typed RPC

```python
from libs.proto.rpc import MeshClient, MeshDispatcher, ServiceRegistry
from libs.proto.contracts.contract import AuthSpec, MethodContract
from libs.proto.types import EffectKind, Idempotency, Mode

class MyReq(TTLVStruct, tag=0x030001, name="my.req.v1"): ...
class MyRes(TTLVStruct, tag=0x030002, name="my.res.v1"): ...

MY_V1 = MethodContract(
    method="run",
    mode=Mode.UNARY,
    request=MyReq, response=MyRes,
    idempotency=Idempotency.KEYED,
    effect=EffectKind.EXTERNAL,
    max_deadline_ms=30_000,
    max_request_bytes=4096, max_response_bytes=4096,
    auth=AuthSpec.mtls(),
)

# Client — one opener per mode
call = await client.open_unary("worker", kind="my.svc/v1", contract=MY_V1)
res  = await call(MyReq(text="hello"))

# Or with retry + circuit breaker + session pool
res = await client.call_unary(
    "worker", kind="my.svc/v1", contract=MY_V1,
    request=MyReq(text="hello"),
    idempotency_key=b"req-42",
)

# Server — one class per service, one method per contract
@service("my.svc/v1")
class MyService:
    @unary(MY_V1)
    async def run(self, call: UnaryServerCall[MyReq, MyRes]) -> None:
        req = await call.request()
        await call.respond(MyRes(text=req.text.upper()))

catalog = ServiceRegistry().add(MyService()).build()
dispatcher = MeshDispatcher(catalog=catalog)
```

All five modes have dedicated openers (`open_unary`, `open_server_stream`, `open_client_stream`, `open_bidi`, `open_datagram`) that **reject a mismatched contract at the call site**, not on the wire.

### Channel (L5)

The raw `Channel` is available when you need it, but `DuplexPump` is what most applications should use:

```python
from libs.proto.channel.duplex_pump import (
    DuplexPump, LocalCredentials, PeerVerification, CreditMode,
)

async with DuplexPump.open_client(
    transport, kind, hello,
    local_creds=LocalCredentials(key=my_key, issue_chain=my_issuer, refresh_every_s=30),
    peer_verify=PeerVerification(verifier=gw_verifier),
    credit_mode=CreditMode.AUTO,
) as pump:
    await pump.send_bytes(b"hello")
    async for chunk in pump:            # recv_bytes / EOF on close
        print(chunk)
```

`DuplexPump` is **composition, not inheritance** — it wraps a `Channel` and exposes only:

- `send_bytes(payload, headers=, timeout=)`
- `recv_bytes(timeout=)` / `async for` iteration
- `close_send(trailers=, timeout=)`
- `release_credit(n)` (in `CreditMode.MANUAL`)
- Read-only properties: `hello`, `terminated`, `send_closed`, `recv_closed`, `credentials`, `peer_id`, `deadline`, `terminal_error`, `peer_trailers`, `send_side`, `recv_side`, `remote_error`

The raw `send` / `recv_message` / `grant_credit` are **not** on the pump — calling them is an `AttributeError`, not a silent race with the pump's background tasks.

---

---

## Protocol Design

Aegis uses explicit protocol structures and bounded message framing.

The protocol is divided into transport, channel, and RPC responsibilities.

### Transport

The transport layer provides authenticated sessions and multiplexed streams.

See [`docs/transport.md`](docs/transport.md).

### Channel

The channel layer defines:

- Channel opening and negotiation.
- Communication modes.
- Message envelopes.
- Fragmentation.
- Flow-control credits.
- Deadlines.
- Cancellation.
- Terminal states.

See [`docs/mesh-protocol.md`](docs/mesh-protocol.md).

### Codecs

The codec implementation defines supported serialization formats and resource limits.

See [`docs/proto.md`](docs/proto.md).

### Capability protocol

Capchain defines capability issuance, attenuation, verification, proof of possession, and authorization-related state.

See [`docs/capchain.md`](docs/capchain.md).

---

## Testing and Verification

Aegis includes unit tests, protocol tests, RPC tests, and integration workflows.

### Unit tests

```bash
uv run pytest tests/unit -v
```

### Protocol tests

```bash
uv run pytest tests/unit/proto -v
```

### Capability-chain tests

```bash
uv run pytest tests/unit/test_capchain.py -v
```

### RPC tests

```bash
uv run pytest tests/unit/proto/rpc/ -v
```

### Static analysis

```bash
uv run ruff check .
uv run mypy libs aegis cli
```

### Identity rotation integration test

The development environment supports testing session replacement during SPIFFE identity rotation.

```bash
docker compose down -v

docker compose build --no-cache orchestrator worker

./scripts/register-entries.sh

docker compose up -d spire-server volumes-init spire-agent

sleep 5

docker compose up -d orchestrator worker

docker compose logs -f orchestrator worker
```

Observe the following:

- New SVIDs are issued.
- New sessions are established.
- Previous sessions are replaced and drained.
- RPC calls continue through the rotation workflow.

The expected behavior and acceptance criteria are documented in the integration tests.

---

## Project Structure

```text
aegis/
├── aegis/
│   ├── services/
│   │   ├── orchestrator/
│   │   ├── worker/
│   │   ├── tools/
│   │   └── llm-gateway/
│   ├── governer/
│   └── clock.py
│
├── cli/
│   └── agentctl/
│
├── deploy/
│   └── dev/
│       └── spire/
│
├── docs/
│   ├── capchain.md
│   ├── mesh-protocol.md
│   ├── proto.md
│   └── transport.md
│
├── libs/
│   ├── agentid/
│   ├── agent_contracts/
│   ├── capchain/
│   ├── config/
│   ├── proto/
│   │   ├── authz/
│   │   ├── channel/
│   │   ├── codecs/
│   │   ├── contracts/
│   │   ├── crypto/
│   │   ├── rpc/
│   │   ├── stream/
│   │   └── tls/
│   └── transport/
│
├── scripts/
├── tests/
├── docker-compose.yml
├── Dockerfile
├── Makefile
├── CHANGELOG.md
├── LICENSE
└── pyproject.toml
```

---

## Specifications

Aegis maintains separate documents for its protocol and security-related designs.

| Document | Scope | Status |
|---|---|---|
| [`transport.md`](docs/transport.md) | L4 transport, multiplexed streams, flow control, TLS, and identity verification | Stable |
| [`mesh-protocol.md`](docs/mesh-protocol.md) | L5–L7 channels, envelopes, contracts, RPC, and lifecycle semantics | Draft v1.3 |
| [`proto.md`](docs/proto.md) | Implementation reference, codecs, protocol structures, and limits | Current |
| [`capchain.md`](docs/capchain.md) | Capability issuance, attenuation, PoP, budget accounting, and revocation | Stable |

The specifications and implementation are maintained separately so that protocol behavior can be reviewed independently of implementation details.

**Implementation status:** Some specification items may be ahead of the implementation. Consult the relevant document's implementation-status notes before relying on a particular behavior.

---

## Roadmap

The roadmap focuses on protocol maturity, interoperability, and operational reliability.

- [x] **v1.0.0** — Identity integration, session transport, DuplexPump, and typed RPC runtime.
- [ ] **v1.1.x** — Governance configuration unification and remaining protocol conformance work.
- [ ] **v1.2.0** — Overlay relay and forwarding.
- [ ] **v1.3.0** — End-to-end sealed channels.
- [ ] **v2.0.0** — Asymmetric codec negotiation and compression.
- [ ] **Observability** — Prometheus metrics and distributed trace integration.
- [ ] **Interoperability** — Additional language implementations of the wire protocol.

Roadmap items are design and development targets, not claims of current availability.

---

## Contributing

Contributions are welcome in:

- Transport and protocol implementation.
- Cryptographic capability verification.
- Property-based testing.
- Codec fuzzing.
- Documentation and operational guides.
- Interoperability implementations in Rust, Go, and other languages.

### Development setup

```bash
git clone https://github.com/waheebedrees/aegis.git
cd aegis

uv sync --all-packages

uv run pytest tests/unit -v

uv run ruff check .
uv run mypy libs aegis cli
```

### Pull request checklist

- [ ] Tests pass.
- [ ] Lint checks pass.
- [ ] Type checks pass.
- [ ] Relevant specifications are updated.
- [ ] New behavior includes appropriate tests.
- [ ] `CHANGELOG.md` is updated when appropriate.

### Security issues

Please do not disclose exploitable vulnerabilities in public issues.

Before publishing the repository, configure an appropriate private vulnerability-reporting channel through GitHub Security Advisories or a verified security contact.

---

## Standards and References

Aegis builds on established standards and protocols:

- [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446)
- [RFC 9266 — Channel Bindings for TLS 1.3](https://www.rfc-editor.org/rfc/rfc9266)
- [RFC 5869 — HKDF](https://www.rfc-editor.org/rfc/rfc5869)
- [RFC 8032 — Ed25519](https://www.rfc-editor.org/rfc/rfc8032)
- [RFC 8949 — CBOR](https://www.rfc-editor.org/rfc/rfc8949)
- [SPIFFE](https://spiffe.io/)
- [SPIRE](https://spiffe.io/docs/latest/spire-about/)

---

## License

Aegis is licensed under the [Apache License 2.0](LICENSE).

---

<div align="center">

### AEGIS

**Identity establishes who you are.  
Cryptography establishes what you can prove.  
Authority establishes what you are allowed to do.**

[GitHub Repository](https://github.com/waheebedrees/aegis) · [Issues](https://github.com/waheebedrees/aegis/issues) · [Discussions](https://github.com/waheebedrees/aegis/discussions)

</div>