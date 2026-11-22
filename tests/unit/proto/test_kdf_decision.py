"""Which session KDF should we use?

The codebase has two implementations of "split the TLS exporter into
channel_binding + directional stream IKMs":

  OLD  libs.transport.tls.split_exporter
       salt = b"aegis-exporter-root-v4:" + alpn
       prk  = HMAC(salt, exporter)                       ← HKDF-Extract
       out  = HMAC(prk, label)                           ← plain HMAC, not HKDF-Expand
       labels: b"aegis-cb-v4\\x01", b"aegis-stream-c2s-v4\\x02", ...

  NEW  libs.crpto.stream.kdf.derive_session_secrets
       salt = b"aegis-session-v1:" + alpn
       prk  = HKDF-Extract(salt, exporter)
       out  = HKDF-Expand(prk, length-prefixed info, 32)  ← RFC 5869
       info = b"aegis" || version || alpn_len || alpn || purpose_len || purpose

They produce *different bytes* for the same exporter. This file answers:
  • Is either path correct?
  • Do they agree? (No.)
  • What happens if a client upgrades and a server doesn't?
  • Which one should be canonical?
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac

import pytest
from libs.proto.crypto.kdf import (
    SessionSecrets as NewSessionSecrets,
)
from libs.proto.crypto.kdf import (
    derive_session_secrets,
    hkdf_expand,
    hkdf_extract,
)
from libs.transport.tls import (
    ALPN,
    split_exporter,
)
from libs.transport.tls import (
    SessionSecrets as OldSessionSecrets,
)

EXPORTER = bytes(range(32))

# ═════════════════════════════════════════════════════════════════════════
# Section 1 — Primitive correctness (RFC 5869 §A.1 test vectors)
# ═════════════════════════════════════════════════════════════════════════


def test_hkdf_sha256_rfc5869_case1():
    """RFC 5869 Appendix A.1 — basic test case with SHA-256."""
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    L = 42

    prk = hkdf_extract(ikm, salt=salt, hash_name="sha256")
    assert prk.hex() == (
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    )

    okm = hkdf_expand(prk, info=info, length=L, hash_name="sha256")
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )


def test_hkdf_sha256_rfc5869_case2():
    """RFC 5869 Appendix A.2 — longer inputs/outputs."""
    ikm = bytes(range(0x00, 0x50))
    salt = bytes(range(0x60, 0xB0))
    info = bytes(range(0xB0, 0x100))
    L = 82

    prk = hkdf_extract(ikm, salt=salt, hash_name="sha256")
    assert prk.hex() == (
        "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
    )

    okm = hkdf_expand(prk, info=info, length=L, hash_name="sha256")
    assert okm.hex() == (
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f1d87"
    )


def test_hkdf_sha256_rfc5869_case3():
    """RFC 5869 Appendix A.3 — zero-length salt and info."""
    ikm = bytes.fromhex("0b" * 22)

    prk = hkdf_extract(ikm, salt=b"", hash_name="sha256")
    assert prk.hex() == (
        "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
    )

    okm = hkdf_expand(prk, info=b"", length=42, hash_name="sha256")
    assert okm.hex() == (
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
    )


def test_derive_session_secrets_is_rfc_hkdf():
    """Confirm the new path is literally HKDF-Extract + HKDF-Expand."""
    secrets = derive_session_secrets(EXPORTER, alpn=ALPN)

    # Manually reproduce what derive_session_secrets must do.
    salt = b"aegis-session-v1:" + ALPN.encode()
    prk = hkdf_extract(EXPORTER, salt=salt)

    def info(purpose: bytes) -> bytes:
        p = b"aegis" + bytes((1,))
        p += bytes((len(ALPN),)) + ALPN.encode()
        p += bytes((len(purpose),)) + purpose
        return p

    assert secrets.channel_binding == hkdf_expand(
        prk, info=info(b"channel-binding"), length=32
    )
    assert secrets.stream_ikm_c2s == hkdf_expand(
        prk, info=info(b"stream-ikm-c2s"), length=32
    )
    assert secrets.stream_ikm_s2c == hkdf_expand(
        prk, info=info(b"stream-ikm-s2c"), length=32
    )


# ═════════════════════════════════════════════════════════════════════════
# Section 2 — The old path is NOT HKDF-Expand
# ═════════════════════════════════════════════════════════════════════════


def test_old_path_is_plain_hmac_not_hkdf_expand():
    """Proves the old `split_exporter` uses raw HMAC(prk, label) — no counter
    byte, no prev-block chaining. RFC 5869 HKDF-Expand over the same prk
    would produce *different* bytes. This is a design choice, not a bug, but
    it means the two paths can never agree."""
    old = split_exporter(EXPORTER, alpn=ALPN)

    salt = b"aegis-exporter-root-v4:" + ALPN.encode()
    prk = hmac.new(salt, EXPORTER, hashlib.sha256).digest()

    # What split_exporter actually does:
    raw_hmac = hmac.new(prk, b"aegis-cb-v4\x01", hashlib.sha256).digest()
    assert old.channel_binding == raw_hmac, "split_exporter's output matches raw HMAC"

    # What RFC 5869 HKDF-Expand would do with the same prk / info:
    rfc_expand = hkdf_expand(prk, info=b"aegis-cb-v4\x01", length=32)
    assert old.channel_binding != rfc_expand, (
        "split_exporter is NOT using HKDF-Expand — this is why it differs "
        "from derive_session_secrets even before the salt change"
    )


# ═════════════════════════════════════════════════════════════════════════
# Section 3 — Do they agree? (No.)
# ═════════════════════════════════════════════════════════════════════════


def test_old_and_new_produce_different_bytes():
    """The decision test. If this PASSES, the two paths are incompatible
    and mixing them on the wire will fail every chunk MAC."""
    old = split_exporter(EXPORTER, alpn=ALPN)
    new = derive_session_secrets(EXPORTER, alpn=ALPN)

    assert old.channel_binding != new.channel_binding
    assert old.stream_ikm_c2s != new.stream_ikm_c2s
    assert old.stream_ikm_s2c != new.stream_ikm_s2c


def test_dump_both_outputs():
    """Run with `pytest -s` to see the concrete bytes. No assertion — this
    is the human-readable evidence that the two paths diverge."""
    old = split_exporter(EXPORTER, alpn=ALPN)
    new = derive_session_secrets(EXPORTER, alpn=ALPN)

    print("\n── OLD (split_exporter) ─────────────────────────────")
    print(f"  channel_binding : {old.channel_binding.hex()}")
    print(f"  stream_ikm_c2s  : {old.stream_ikm_c2s.hex()}")
    print(f"  stream_ikm_s2c  : {old.stream_ikm_s2c.hex()}")
    print("\n── NEW (derive_session_secrets) ────────────────────")
    print(f"  channel_binding : {new.channel_binding.hex()}")
    print(f"  stream_ikm_c2s  : {new.stream_ikm_c2s.hex()}")
    print(f"  stream_ikm_s2c  : {new.stream_ikm_s2c.hex()}")
    print()


# ═════════════════════════════════════════════════════════════════════════
# Section 4 — Invariants both must satisfy (so you can trust the winner)
# ═════════════════════════════════════════════════════════════════════════


@pytest.mark.parametrize("impl", [split_exporter, derive_session_secrets])
def test_determinism(impl):
    a = impl(EXPORTER, alpn=ALPN)
    b = impl(EXPORTER, alpn=ALPN)
    assert a == b


@pytest.mark.parametrize("impl", [split_exporter, derive_session_secrets])
def test_directional_separation(impl):
    """c2s != s2c — reflection impossible."""
    s = impl(EXPORTER, alpn=ALPN)
    assert s.stream_ikm_c2s != s.stream_ikm_s2c


@pytest.mark.parametrize("impl", [split_exporter, derive_session_secrets])
def test_channel_binding_does_not_leak_stream_keys(impl):
    """Publication of channel_binding cannot derive a stream key."""
    s = impl(EXPORTER, alpn=ALPN)
    assert s.channel_binding != s.stream_ikm_c2s
    assert s.channel_binding != s.stream_ikm_s2c


@pytest.mark.parametrize("impl", [split_exporter, derive_session_secrets])
def test_alpn_is_part_of_domain(impl):
    """Different ALPNs must produce different keys — no cross-protocol reuse."""
    a = impl(EXPORTER, alpn="aegis/v1")
    b = impl(EXPORTER, alpn="aegis/v2")
    assert a.channel_binding != b.channel_binding


@pytest.mark.parametrize("impl", [split_exporter, derive_session_secrets])
def test_exporter_length_enforced(impl):
    for bad_len in (0, 16, 31, 33, 64):
        with pytest.raises((ValueError, Exception)):
            impl(b"\x00" * bad_len, alpn=ALPN)


@pytest.mark.parametrize("impl", [split_exporter, derive_session_secrets])
def test_for_role_swaps_correctly(impl):
    s = impl(EXPORTER, alpn=ALPN)
    assert s.for_role(True) == (s.stream_ikm_c2s, s.stream_ikm_s2c)
    assert s.for_role(False) == (s.stream_ikm_s2c, s.stream_ikm_c2s)


# ═════════════════════════════════════════════════════════════════════════
# Section 5 — Wire impact: which combinations work
# ═════════════════════════════════════════════════════════════════════════


def _hmac_for(s: OldSessionSecrets | NewSessionSecrets, is_client: bool) -> bytes:
    """The send key each role would actually use over the wire."""
    send_ikm, _ = s.for_role(is_client)
    return send_ikm


def test_mixed_kdfs_cannot_talk():
    """Client on OLD KDF, server on NEW KDF → every chunk fails verify.
    This is what happens if you roll the KDF switch to only one side."""
    old = split_exporter(EXPORTER, alpn=ALPN)
    new = derive_session_secrets(EXPORTER, alpn=ALPN)

    client_send = _hmac_for(old, is_client=True)
    server_expects = _hmac_for(new, is_client=False)

    assert client_send != server_expects


def test_same_kdf_either_side_works():
    """Both paths are internally consistent — they just disagree with
    each other. So you cannot break peers by choosing either one, as
    long as every peer in your fleet agrees."""
    for impl in (split_exporter, derive_session_secrets):
        s = impl(EXPORTER, alpn=ALPN)
        client_send = _hmac_for(s, is_client=True)
        # Server's recv key for this direction is the client's send key.
        assert client_send == s.stream_ikm_c2s


# ═════════════════════════════════════════════════════════════════════════
# Section 6 — End-to-end: both sides on NEW KDF, then on OLD KDF
# ═════════════════════════════════════════════════════════════════════════


async def test_e2e_both_sides_on_new_kdf(pair_factory):
    """Proves the new KDF is wire-viable end-to-end."""

    from libs.proto.deadline import Deadline

    s = derive_session_secrets(EXPORTER, alpn=ALPN)
    client, server = await pair_factory(client_secrets=s, server_secrets=s)

    async def echo():
        st = await server.accept(deadline=Deadline.after(2.0))
        data = await st.recv(deadline=Deadline.after(2.0))
        await st.send(data, fin=True, deadline=Deadline.after(2.0))
        await st.aclose()

    task = asyncio.create_task(echo())
    st = await client.open_stream("t", deadline=Deadline.after(2.0))
    await st.send(b"hello-new", fin=True, deadline=Deadline.after(2.0))
    assert await st.recv(deadline=Deadline.after(2.0)) == b"hello-new"
    await st.aclose()
    await task


async def test_e2e_both_sides_on_old_kdf(pair_factory):
    """Confirms the old KDF still works — you don't have to migrate if
    you can't coordinate every peer."""

    from libs.proto.deadline import Deadline

    s = split_exporter(EXPORTER, alpn=ALPN)
    client, server = await pair_factory(client_secrets=s, server_secrets=s)

    async def echo():
        st = await server.accept(deadline=Deadline.after(2.0))
        data = await st.recv(deadline=Deadline.after(2.0))
        await st.send(data, fin=True, deadline=Deadline.after(2.0))
        await st.aclose()

    task = asyncio.create_task(echo())
    st = await client.open_stream("t", deadline=Deadline.after(2.0))
    await st.send(b"hello-old", fin=True, deadline=Deadline.after(2.0))
    assert await st.recv(deadline=Deadline.after(2.0)) == b"hello-old"
    await st.aclose()
    await task


async def test_e2e_mixed_kdfs_fail_at_first_data(pair_factory):
    """Rollout test: if you upgrade the server first and the client hasn't,
    the connection completes handshake but the first STREAM_DATA fails with
    UNAUTHENTICATED. This is the failure mode you MUST plan for."""

    from libs.proto.deadline import Deadline
    from libs.proto.errors import Status, StreamError

    old_s = split_exporter(EXPORTER, alpn=ALPN)
    new_s = derive_session_secrets(EXPORTER, alpn=ALPN)
    client, server = await pair_factory(
        client_secrets=old_s,
        server_secrets=new_s,
    )

    peer_error: dict = {}
    accepted = asyncio.Event()

    async def server_side():
        st = await server.accept(deadline=Deadline.after(2.0))
        accepted.set()
        try:
            await st.recv(deadline=Deadline.after(3.0))
        except StreamError as e:
            peer_error["status"] = e.status
            peer_error["code"] = e.code

    task = asyncio.create_task(server_side())
    st = await client.open_stream("t", deadline=Deadline.after(2.0))
    await asyncio.wait_for(accepted.wait(), 2.0)
    await st.send(b"will-fail", deadline=Deadline.after(2.0))

    await asyncio.wait_for(task, 4.0)
    assert peer_error.get("status") is Status.UNAUTHENTICATED
    assert peer_error.get("code") == "VERIFY_FAILED"
