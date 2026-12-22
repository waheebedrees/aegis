# Changelog

All notable changes to Aegis.

## [1.0.1] — 2026-12-22

### Fixed

- **identity** — `SSLContextHolder.reload_from_snapshot` passed `"aegis/v1"` (a
  string) to `set_alpn_protocols`, which iterates its argument and set the ALPN
  list to `['a','e','g','i','s','/','v','1']`. Every post-rotation TLS handshake
  failed with `ALPN mismatch: got 'a', allowed ('aegis/v1',)`. Fixed to pass
  `[ALPN]`, and removed the redundant call (ALPN is set once at context build
  time and never changes across rotations).

- **stream** — During SVID rotation, old sessions remained in the pool past
  their cert's `notAfter` and failed the next operation with `CERT_EXPIRED`. The
  session layer now establishes a new session before tearing down the old one,
  routes new streams to the new session, and closes the old with an explicit
  rotation reason. In-flight streams on the old session complete normally.
  Observed across two SVID rotations in dev: zero `CERT_EXPIRED`, zero
  `circuit open`, zero failed calls.

- **rpc** — `MeshClient.call_unary`'s catch-all recorded the circuit-open
  `CallError` itself as a new error, resetting the half-open timer on every
  rejection. Once open, the breaker stayed open even after the peer recovered.
  Fixed: skip `record_error` when the exception is the circuit-open rejection
  (detected by an attribute, not message text). Also added `pool.invalidate`
  for `TransportError`/`StreamError` so a failed session isn't retried.

- **rpc** — Restored the `AuthKind.CAPCHAIN` branch in `_check_auth`: missing
  `creds.token` → `UNAUTHENTICATED`, missing `creds.pop` when `require_pop` →
  `UNAUTHENTICATED`. `test_capchain_missing_token` now passes.

### Changed

- **channel** — `DuplexPump` refactored from inheriting `Channel` to wrapping
  one (`self._ch`). The pump now exposes only its own queue-based API
  (`send_bytes`, `recv_bytes`, `close_send`, `release_credit`) plus read-only
  forwarding properties (`hello`, `terminated`, `send_closed`, `recv_closed`,
  `credentials`, `terminal_error`, `peer_id`, `deadline`, `send_side`,
  `recv_side`, `remote_error`, `peer_trailers`, …). Calling `pump.send(...)` is
  now an `AttributeError` instead of a silent race with the pump's `_writer`.
  `open_client` / `accept_server` still perform the full auth handshake and
  wrap the resulting `Channel`.

- **config** — Moved `config/` under `libs/config/` so it packages into the
  `aegis-libs` wheel. Previously the container's `ModuleNotFoundError: No
  module named 'config'` was because `config/` was at repo root and neither
  Dockerfile stage copied it.

- **services** — orchestrator and worker `main.py` wire `DuplexPump` into the
  mesh path (was plain `Channel`). New `libs/agent_contracts/` package holds
  the shared `WORKER_RUN_V1` contract for the orchestrator↔worker RPC.

### Added

- **rpc** — `libs/proto/rpc/pool.py` (SessionPool, CircuitBreaker, RetryPolicy)
  and `idempotency.py` (KEYED replay store), `single_flight.py` (coalescing
  primitive), `builtin.py` (health/discovery/control), `admission.py`
  (`AdmissionController`), `interceptors.py` (`InterceptorChain`).

- **tests** — `tests/unit/proto/rpc/test_rpc_e2e.py` covering all 5 modes,
  drain/resume, role policy, idempotency (completed/in-progress/fingerprint
  mismatch), deadline, crash, cancellation, large-payload fragmentation, bidi
  trailers, empty streams, capchain missing-token.

## [1.0.0] — YYYY-MM-DD

Initial release of the Aegis mesh protocol stack: L5 Channel, L6 RPC runtime,
L7 service contracts, SPIFFE mTLS identity layer, capability-chain auth,
governance bundle loader, `MeshDispatcher`/`MeshClient`/`ServiceRegistry`.
