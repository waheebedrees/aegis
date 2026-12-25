import pytest
from libs.proto.authz.capability import (
    AuthzError, CapabilityKey, CapabilityVerifier, Presenter, Purpose,
    delegate, issue, parse_chain, present,
)
from libs.proto.authz.channel_authz import ChannelAuthorizer
from libs.proto.channel._common import ChannelCredentials
from libs.proto.channel.hello import ChannelHello, Mode
from libs.proto.channel.limits import Role
from libs.proto.errors import ProtocolError

AUTHZ, ORIGIN, RELAY, DEST = (f"spiffe://aegis/{n}" for n in ("authz", "origin", "relay", "dest"))
CB_A, CB_B = b"\x01" * 32, b"\x02" * 32
HELLO = ChannelHello(mode=Mode.BIDI, method="svc.echo")
RAW = HELLO.encode()


@pytest.fixture
def w():
    root, origin, relay = (CapabilityKey.generate() for _ in range(3))
    cap = issue(root, issuer_id=AUTHZ, subject_id=ORIGIN, audience_ids=[RELAY, DEST],
                subject_cnf=origin.public_bytes, kinds=["rpc"],
                methods=["svc.echo", "svc.sum"], modes=[Mode.UNARY, Mode.BIDI])
    return dict(root=root, origin=origin, relay=relay, cap=cap,
                dest=CapabilityVerifier(self_id=DEST, trusted_roots={AUTHZ: root.public_bytes}))


def _present(w, chain=None, key=None, **kw):
    args = dict(channel_binding=CB_A, kind="rpc", hello_raw=RAW,
                method=HELLO.method, mode=HELLO.mode) | kw
    return present(chain or w["cap"], key or w["origin"], **args)


def _verify(w, t, p, **kw):
    args = dict(token=t, pop=p, peer_id=ORIGIN, channel_binding=CB_A, kind="rpc",
                hello_raw=RAW, method=HELLO.method, mode=HELLO.mode) | kw
    return w["dest"].verify(**args)


def test_open_roundtrip(w):
    g = _verify(w, *_present(w))
    assert g.subject == ORIGIN and g.depth == 1 and g.purpose is Purpose.OPEN


@pytest.mark.parametrize("kw, code", [
    (dict(channel_binding=CB_B), "POP_INVALID"),                        # other session
    (dict(hello_raw=ChannelHello(mode=Mode.BIDI, method="svc.echo",
                                 deadline_ms=1).encode()), "POP_INVALID"),  # hello swapped
    (dict(peer_id=RELAY), "SUBJECT"),
    (dict(kind="other"), "SCOPE_KIND"),
    (dict(method="svc.admin"), "SCOPE_METHOD"),
    (dict(mode=Mode.SERVER_STREAM), "SCOPE_MODE"),
    (dict(purpose=Purpose.REFRESH, seq=1), "POP_INVALID"),              # OPEN reused as refresh
])
def test_open_rejections(w, kw, code):
    t, p = _present(w)
    with pytest.raises(AuthzError) as e:
        _verify(w, t, p, **kw)
    assert e.value.code == code


def test_refresh_bound_to_seq_and_direction(w):
    t, p = _present(w, purpose=Purpose.REFRESH, seq=3)
    assert _verify(w, t, p, purpose=Purpose.REFRESH, seq=3).seq == 3
    for kw in (dict(seq=4), dict(seq=3, presenter=Presenter.ACCEPTOR)):
        with pytest.raises(AuthzError, match="POP_INVALID"):
            _verify(w, t, p, purpose=Purpose.REFRESH, **kw)


def test_delegation_narrows_audience(w):
    chain = delegate(w["cap"], w["origin"], subject_id=RELAY,
                     subject_cnf=w["relay"].public_bytes,
                     audience_ids=[DEST], methods=["svc.echo"], modes=[Mode.BIDI])
    g = _verify(w, *_present(w, chain, w["relay"]), peer_id=RELAY)
    assert g.depth == 2 and g.audiences == {DEST} and g.methods == {"svc.echo"}


@pytest.mark.parametrize("kw", [
    dict(methods=["*"]),
    dict(modes=[Mode.BIDI, Mode.DATAGRAM]),
    dict(audience_ids=[DEST, "spiffe://aegis/evil"]),
])
def test_delegation_cannot_widen(w, kw):
    with pytest.raises(AuthzError, match="CHAIN_"):
        delegate(w["cap"], w["origin"], subject_id=RELAY,
                 subject_cnf=w["relay"].public_bytes, **kw)


def test_untrusted_root_and_tamper(w):
    rogue = CapabilityKey.generate()
    cap = issue(rogue, issuer_id="spiffe://aegis/rogue", subject_id=ORIGIN, audience_ids=[DEST],
                subject_cnf=w["origin"].public_bytes, kinds=["rpc"],
                methods=["*"], modes=[Mode.BIDI])
    with pytest.raises(AuthzError, match="UNTRUSTED_ISSUER"):
        _verify(w, *_present(w, cap))
    t, p = _present(w)
    with pytest.raises(AuthzError, match="SIGNATURE"):
        _verify(w, t[:-1] + bytes([t[-1] ^ 1]), p)


def test_canonical_parse(w):
    link = parse_chain(w["cap"])[0]
    assert parse_chain(b"\x01" + link.raw)[0] == link
    with pytest.raises(AuthzError, match="MALFORMED"):
        parse_chain(w["cap"] + b"\x00")


def _creds(t, p, seq=0):
    return ChannelCredentials(peer_id=ORIGIN, channel_binding=CB_A,
                              token=t, pop=p, seq=seq, claims=None)


def test_authorizer_open_then_refresh(w):
    authz = ChannelAuthorizer(w["dest"], kind="rpc", hello_raw=RAW, local_role=Role.ACCEPTOR)
    assert authz(_creds(*_present(w)), HELLO).purpose is Purpose.OPEN
    t, p = _present(w, purpose=Purpose.REFRESH, seq=1)
    assert authz(_creds(t, p, seq=1), HELLO).seq == 1
    with pytest.raises(ProtocolError) as e:                 # replayed seq
        authz(_creds(t, p, seq=1), HELLO)
    assert "BAD_SEQ" in e.value.detail