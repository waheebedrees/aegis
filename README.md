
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

## Quick Start

### Prerequisites

- Python 3.11+
- [uv](https://github.com/astral-sh/uv)
- Docker
- Docker Compose
- Linux, macOS, or Windows with WSL2

### 1. Clone and install

```bash
git clone https://github.com/waheebedrees/aegis.git
cd aegis

uv sync
```

### 2. Configure the environment

```bash
cp .env.example .env
```

Configure the development environment with your local database and trust-domain settings.

```env
REDIS_PASSWORD=change_this_password
POSTGRES_USER=capchain
POSTGRES_PASSWORD=change_this_password
POSTGRES_DB=capchain
TRUST_DOMAIN=spire.lab.acme
```

Use development-only credentials. Never commit real secrets.

### 3. Bootstrap governance

Aegis includes a CLI for creating and validating governance configuration.

The following is an example development workflow:

```bash
# Generate Ed25519 keys
uv run aegis gen-keys --dir keys --agents node-2

# Initialize governance
uv run aegis init \
    --issuer-key keys/issuer.pub \
    --issuer-spiffe spiffe://spire.lab.acme/orchestrator \
    --enrollment-key keys/enrollment.pub \
    --not-before 2026-01-01T00:00:00Z \
    --expires-at 2026-04-01T00:00:00Z \
    --out config/governance.toml

# Define tool pricing
uv run aegis add-pricing --tool compute:execute --base 1000
uv run aegis add-pricing --tool database:query --base 500

# Define delegation relationships
uv run aegis add-edge \
    --parent spiffe://spire.lab.acme/orchestrator \
    --child spiffe://spire.lab.acme/worker \
    --max-ttl 3600 \
    --max-children 4 \
    --ceiling-tools "compute:execute,database:query" \
    --ceiling-budget 5000000 \
    --ceiling-audience spiffe://spire.lab.acme/gateway

# Define initial issuance policy
uv run aegis add-issuance \
    --holder spiffe://spire.lab.acme/worker \
    --ttl 600 \
    --max-depth 2 \
    --model key_bound \
    --scope-tools "compute:execute,database:query" \
    --scope-budget 1000000 \
    --scope-audience spiffe://spire.lab.acme/gateway

# Validate and sign
uv run aegis validate
uv run aegis sign \
    --key keys/authority.seed \
    --out config/governance.bundle
```

The resulting signed governance bundle is distributed to the participating nodes and verified against the configured authority keys.

### 4. Start the development infrastructure

```bash
make certs
make volume
make up
make status
make entries
```

This starts the development environment, including the SPIRE infrastructure, PostgreSQL, Redis, and configured workloads.

### 5. Run the tests

```bash
uv run pytest tests/unit -v
```

For a complete integration environment, follow the deployment and testing instructions in the repository.

---

## API Overview

The following examples illustrate the primary programming interfaces. Consult the implementation and specifications for complete configuration requirements.

### Identity bootstrap

```python
from agentid.identity import bootstrap

boot = await bootstrap(
    watch=True,
    socket_path="unix:///run/spire/sockets/agent.sock",
)

print(boot.spiffe_id)
print(boot.identity.current)

client_ssl = boot.ssl.client
server_ssl = boot.ssl.server

await boot.stop()
```

The identity service exposes snapshots and rotation notifications.

### Capability issuance and delegation

```python
import libs.capchain.capchain as cc

root = cc.issue_root(
    issuer_key,
    issuer_id,
    holder_id,
    model=cc.Model.KEY_BOUND,
    cnf_pub=holder_public_key,
    audience="spiffe://acme/gateway",
    tools=["compute:execute", "database:query"],
    budget_micros=1_000_000,
    ttl_seconds=3600,
    max_depth=3,
)

child = cc.attenuate(
    parent_token=root,
    parent_key=holder_key,
    new_holder="spiffe://acme/subworker",
    cnf_pub=subworker_public_key,
    tools=["database:query"],
    budget_micros=100_000,
    ttl_seconds=300,
)
```

The child capability narrows the parent's authority.

### Typed RPC

```python
from libs.proto.rpc import MeshClient

client = MeshClient(
    spec,
    dialer_config=DialerConfig(
        ssl_context=boot.ssl.client,
    ),
)

result = await client.call_unary(
    "worker",
    kind="aegis.worker/v1",
    contract=WORKER_RUN_V1,
    request=WorkerTaskReq(
        task_id="task-001",
        payload="hello",
    ),
)

print(result)
```

The RPC runtime uses explicit method contracts to define the communication interface.

### Channel communication

For applications requiring lower-level access to the channel abstraction:

```python
from libs.proto.channel.duplex_pump import (
    DuplexPump,
    LocalCredentials,
    PeerVerification,
    CreditMode,
)

async with DuplexPump.open_client(
    transport,
    kind,
    hello,
    local_creds=LocalCredentials(
        key=my_key,
        issue_chain=my_issuer,
        refresh_every_s=30,
    ),
    peer_verify=PeerVerification(
        verifier=gw_verifier,
    ),
    credit_mode=CreditMode.AUTO,
) as pump:

    await pump.send_bytes(b"hello")

    async for chunk in pump:
        print(chunk)
```

`DuplexPump` provides a higher-level interface while preserving the underlying channel's lifecycle and protocol semantics.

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