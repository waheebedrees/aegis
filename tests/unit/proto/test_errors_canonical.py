"""One Status, one hierarchy, one table per scope. If any of these
tests fails, drift has returned."""

from __future__ import annotations

import pytest
from libs.proto.errors import (
    AegisError,
    ChannelError,
    DeadlineExceeded,
    ProtocolError,
    ProtocolViolation,
    RemoteError,
    Scope,
    Status,
    StreamError,
    TLSSetupError,
    TransportError,
    close_reason,
    to_channel_error,
)

# ── One hierarchy ───────────────────────────────────────────────────


def test_every_error_is_aegis():
    for cls in (
        TLSSetupError,
        TransportError,
        ProtocolViolation,
        StreamError,
        DeadlineExceeded,
        ChannelError,
        ProtocolError,
        RemoteError,
    ):
        assert issubclass(cls, AegisError), cls.__name__


def test_stream_error_cannot_be_connection_scoped():
    with pytest.raises(ValueError):
        StreamError("SEQ", scope=Scope.CONNECTION)


#


def test_status_values_dense_and_unique():
    values = [s.value for s in Status]
    assert values == list(range(len(values))), (
        f"Status must be dense 0..N; got {values}"
    )


def test_status_no_duplicate_names():
    names = [s.name for s in Status]
    assert len(names) == len(set(names))


def test_retryable_sets_are_canonical():
    from libs.proto.errors import IDEMPOTENT_ONLY_RETRY, RETRYABLE

    assert RETRYABLE == frozenset(
        {
            Status.UNAVAILABLE,
            Status.RESOURCE_EXHAUSTED,
            Status.ABORTED,
            Status.DEADLINE_EXCEEDED,
        }
    )
    assert IDEMPOTENT_ONLY_RETRY == frozenset(
        {
            Status.INTERNAL,
            Status.DATA_LOSS,
        }
    )


# ── Tables complete relative to raises in the codebase ─────────────


def _codes_raised_by(module_path, error_class_name):
    """Crudely find every `raise StreamError("CODE"` etc. in a module.
    Returns the set of codes. Skips dynamic uses (raise from a var)."""
    import re

    with open(module_path) as f:
        src = f.read()
    pattern = rf'raise\s+{error_class_name}\(\s*["\']([A-Z_]+)["\']'
    return set(re.findall(pattern, src))


def test_stream_codes_are_classified():
    """Every `raise StreamError("X")` must have X in the table."""
    import libs.proto.stream.session as sess

    raised = _codes_raised_by(sess.__file__, "StreamError")
    missing = raised - set(StreamError._CODE_STATUS)
    assert not missing, (
        f"StreamError codes raised but not in _CODE_STATUS: {missing}\n"
        f"Add them to StreamError._CODE_STATUS in libs/proto/errors.py"
    )


def test_transport_codes_are_classified():
    import libs.proto.stream.session as sess

    raised = _codes_raised_by(sess.__file__, "TransportError")
    missing = raised - set(TransportError._CODE_STATUS)
    assert not missing, (
        f"TransportError codes raised but not in _CODE_STATUS: {missing}\n"
        f"Add them to TransportError._CODE_STATUS in libs/proto/errors.py"
    )


def test_setup_codes_are_classified():
    import libs.transport.identity.spiffe_authorizer as spiffe
    import libs.transport.tls as tls

    raised = (
        _codes_raised_by(tls.__file__, "TransportSetupError")
        | _codes_raised_by(tls.__file__, "SetupError")
        | _codes_raised_by(spiffe.__file__, "TransportSetupError")
        | _codes_raised_by(spiffe.__file__, "SetupError")
    )
    missing = raised - set(TLSSetupError._CODE_STATUS)
    assert not missing, f"SetupError codes raised but not in _CODE_STATUS: {missing}"


# ── Wire form: string form survives any Status rename ──────────────


def test_close_reason_is_string_form():
    e = TransportError("PING_TIMEOUT")
    reason = close_reason(e)
    assert reason == "DEADLINE_EXCEEDED/PING_TIMEOUT"
    # Round-trip: split and look up the class's table.
    _, code = reason.split("/", 1)
    assert TransportError._CODE_STATUS[code] is Status.DEADLINE_EXCEEDED


# ── Boundary translation ───────────────────────────────────────────


@pytest.mark.parametrize(
    "exc,expected_status,expected_prefix",
    [
        (StreamError("SEQ"), Status.MALFORMED, "stream:"),
        (StreamError("CHUNK_TOO_LARGE"), Status.OUT_OF_RANGE, "stream:"),
        (TransportError("PING_TIMEOUT"), Status.DEADLINE_EXCEEDED, "transport:"),
        (TLSSetupError("CERT_EXPIRED"), Status.UNAUTHENTICATED, "transport:"),
        (DeadlineExceeded("send"), Status.DEADLINE_EXCEEDED, None),
        (ProtocolViolation("SEQ"), Status.MALFORMED, "transport:"),
    ],
)
def test_to_channel_error_preserves_status(exc, expected_status, expected_prefix):
    out = to_channel_error(exc)
    assert isinstance(out, ChannelError)
    assert out.status is expected_status
    if expected_prefix is not None:
        assert out.detail.startswith(expected_prefix)


def test_to_channel_error_never_leaks_str():
    class Weird(Exception):
        def __str__(self):
            return "peer-secret-value-xyz"

    out = to_channel_error(Weird())
    assert "peer-secret-value-xyz" not in str(out)
    assert out.status is Status.INTERNAL


def test_to_channel_error_passthrough():
    original = ProtocolError(Status.PERMISSION_DENIED, "denied")
    assert to_channel_error(original) is original
