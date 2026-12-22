# Changelog

All notable changes to Aegis.

## [1.0.0] — 2026-12-22

Initial release of the Aegis mesh protocol stack: L5 Channel, L6 RPC runtime,
L7 service contracts, SPIFFE mTLS identity layer, capability-chain auth,
governance bundle loader, `MeshDispatcher`/`MeshClient`/`ServiceRegistry`.

### Highlights

- **Identity** — zero-downtime SVID rotation: `SSLContextHolder.reload_from_snapshot`
  now passes `[ALPN]` (list) instead of `"aegis/v1"` (string) so post-rotation
  handshakes succeed. Sessions overlap across rotation — new session is
  established before the old one closes; old closes with a rotation reason
  instead of `CERT_EXPIRED`.
- **Channel** — `DuplexPump` wraps a `Channel` by composition (`self._ch`),
  exposing only `send_bytes` / `recv_bytes` / `close_send` / `release_credit`
  plus read-only forwarding properties. `pump.send(...)` is an `AttributeError`
  instead of a silent race with the pump's `_writer` task.
- **RPC** — `MeshClient` per-mode openers (`open_unary`, `open_server_stream`,
  `open_client_stream`, `open_bidi`, `open_datagram`) that reject a mismatched
  `contract.mode` at the call site. `call_unary` retries with a `RetryPolicy`
  and circuit breaker; the breaker no longer self-resets on circuit-open
  rejections. `SessionPool`, `IdempotencyStore`, `SingleFlight` primitives.
- **Config** — `config/` moved under `libs/config/` so it packages into the
  `aegis-libs` wheel. Fixes the container `ModuleNotFoundError: No module
  named 'config'`.
- **Services** — orchestrator↔worker RPC over SPIFFE mTLS end-to-end with
  `AgentService` / `WorkerService` reference implementations and shared
  `libs/agent_contracts/` (`WORKER_RUN_V1`).
- **Authz** — restored the `AuthKind.CAPCHAIN` branch in `_check_auth` so
  missing `token`/`pop` reject with `UNAUTHENTICATED`.

### Added

- `libs/proto/rpc/pool.py` — `SessionPool`, `CircuitBreaker`, `RetryPolicy`
- `libs/proto/rpc/idempotency.py` — `KEYED` replay store
- `libs/proto/rpc/single_flight.py` — coalescing primitive for resolvers
- `libs/proto/rpc/builtin.py` — health, discovery, control services
- `libs/proto/rpc/admission.py` — `AdmissionController` with reserved core pool
- `libs/proto/rpc/interceptors.py` — `InterceptorChain`
- `libs/proto/channel/duplex_pump.py` — queue-based background reader/writer
  with credit management and credential refresh
- `libs/agent_contracts/` — shared `MethodContract` declarations
- `tests/unit/proto/rpc/test_rpc_e2e.py` — 20 tests: all 5 modes, drain/resume,
  role policy, idempotency (completed/in-progress/fingerprint mismatch),
  deadline, crash, cancellation, large-payload fragmentation, bidi trailers,
  empty streams, capchain missing-token
