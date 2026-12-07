"""
Property-based fuzzing of everything that parses bytes from the network or from files.

Rule under test: for ANY input (random bytes, or a valid message with bytes flipped, cut, inserted
or appended) a parser either returns a result or raises a pqchannel.errors.PQCError subclass. Any
other exception (IndexError, struct.error, ValueError, UnicodeDecodeError, ...) is a bug: it can
crash a gateway or leak, through the error type, which check failed.

    pytest tests/test_fuzz.py                              # quick (CI on every push)
    HYPOTHESIS_PROFILE=fuzz pytest tests/test_fuzz.py      # long run (nightly CI job / before a release)
"""
import os

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import HealthCheck, given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from pqchannel import bhttp, envelope, kem, ohttp, session, sign  # noqa: E402
from pqchannel.errors import PQCError  # noqa: E402

settings.register_profile("default", max_examples=150, deadline=None,
                          suppress_health_check=[HealthCheck.too_slow])
settings.register_profile("fuzz", max_examples=5000, deadline=None,
                          suppress_health_check=[HealthCheck.too_slow])
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))

# ---- fixtures built once (key generation is the slow part) -------------------------------------
SERVER = kem.generate_keypair()
PSK = os.urandom(32)
DEV_SIGN = sign.generate_keypair()
_dev, HELLO = session.DeviceSession.connect(SERVER.public_key, b"meter-1", psk=PSK)
_dev2, HELLO_SIGNED = session.DeviceSession.connect(SERVER.public_key, b"meter-2", signing_key=DEV_SIGN.private_key)
UP = _dev.seal(b'{"kwh": 12.7}', aad=b"t")
_HS, HELLO_FS = session.DeviceHandshake.start(SERVER.public_key, b"meter-1", psk=PSK, timestamp=False)
ACK = session.SessionServer(SERVER.private_key, device_psks={b"meter-1": PSK}, max_hello_age=None).accept(HELLO_FS).ack

GW = ohttp.GatewayKey.generate(1)
REQ = bhttp.Request("POST", "https", "api.example", "/v1/orders", [("content-type", "application/json")],
                    b'{"amount": 1}').encode()
ENC_REQ, CLIENT_CTX = ohttp.encapsulate_request(GW.config, REQ)
_, SERVER_CTX, _ = ohttp.decapsulate_request({1: GW}, ENC_REQ)
RESP = bhttp.Response(200, [("content-type", "text/plain")], b"ok").encode()
ENC_RESP = SERVER_CTX.encapsulate(RESP)
KEYCFG = GW.config.encode()
SEALED = envelope.seal(SERVER.public_key, b"secret", aad=b"a")
SIG = sign.sign(DEV_SIGN.private_key, b"msg")


def mutated(valid: bytes):
    """Random bytes, or `valid` damaged in the ways a network or an attacker would damage it."""
    n = len(valid)
    flip = st.tuples(st.integers(0, max(n - 1, 0)), st.integers(1, 255)).map(
        lambda t: valid[:t[0]] + bytes([valid[t[0]] ^ t[1]]) + valid[t[0] + 1:] if n else valid)
    cut = st.integers(0, n).map(lambda i: valid[:i])
    insert = st.tuples(st.integers(0, n), st.binary(min_size=1, max_size=16)).map(
        lambda t: valid[:t[0]] + t[1] + valid[t[0]:])
    append = st.binary(min_size=1, max_size=64).map(lambda b: valid + b)
    splice = st.tuples(st.integers(0, n), st.binary(max_size=64)).map(lambda t: valid[:t[0]] + t[1])
    return st.one_of(st.binary(max_size=2 * n + 64), flip, cut, insert, append, splice)


def only_pqc_errors(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except PQCError:
        pass


# ---- session (IoT) -------------------------------------------------------------------------------
@given(mutated(HELLO))
def test_session_hello(data):
    srv = session.SessionServer(SERVER.private_key, device_psks={b"meter-1": PSK},
                                device_keys={b"meter-2": DEV_SIGN.public_key}, max_hello_age=None)
    only_pqc_errors(srv.accept, data)


@given(mutated(HELLO_SIGNED))
def test_session_signed_hello(data):
    srv = session.SessionServer(SERVER.private_key, device_keys={b"meter-2": DEV_SIGN.public_key},
                                max_hello_age=None)
    only_pqc_errors(srv.accept, data)


@given(mutated(UP))
def test_session_message(data):
    srv = session.SessionServer(SERVER.private_key, device_psks={b"meter-1": PSK}, max_hello_age=None)
    srv.accept(HELLO)
    only_pqc_errors(srv.open, data, aad=b"t")
    only_pqc_errors(_dev.open, data, aad=b"t")


@given(mutated(HELLO_FS))
def test_session_forward_secret_hello(data):
    srv = session.SessionServer(SERVER.private_key, device_psks={b"meter-1": PSK}, max_hello_age=None)
    only_pqc_errors(srv.accept, data)


@given(mutated(ACK))
def test_session_ack(data):
    hs = session.DeviceHandshake(_HS._scheme, _HS._eph_sk, _HS.hello_id, _HS._fs_psk, _HS._hello_to_tag)
    try:
        hs.finish(data)
    except PQCError:
        return
    assert data == ACK      # only the genuine ack is accepted


# ---- OHTTP / BHTTP (web) ---------------------------------------------------------------------------
@given(mutated(ENC_REQ))
def test_ohttp_request(data):
    only_pqc_errors(ohttp.decapsulate_request, {1: GW}, data)


@given(mutated(ENC_RESP))
def test_ohttp_response(data):
    only_pqc_errors(CLIENT_CTX.decapsulate, data)


@given(mutated(KEYCFG))
def test_ohttp_key_config(data):
    only_pqc_errors(ohttp.KeyConfig.decode, data)
    only_pqc_errors(ohttp.decode_key_list, data)


@given(mutated(REQ))
def test_bhttp_request(data):
    only_pqc_errors(bhttp.Request.decode, data)


@given(mutated(RESP))
def test_bhttp_response(data):
    only_pqc_errors(bhttp.Response.decode, data)


# ---- keys, envelopes, signatures -------------------------------------------------------------------
@given(mutated(SEALED))
def test_envelope_open(data):
    only_pqc_errors(envelope.open, SERVER.private_key, data, aad=b"a")


@given(mutated(SERVER.private_key))
def test_kem_private_key_parsing(data):
    only_pqc_errors(envelope.open, data, SEALED, aad=b"a")
    only_pqc_errors(session.SessionServer, data)


@given(mutated(SERVER.public_key))
def test_kem_public_key_parsing(data):
    only_pqc_errors(envelope.seal, data, b"x")
    only_pqc_errors(session.DeviceSession.connect, data, b"d")


@given(mutated(SIG), mutated(DEV_SIGN.public_key))
def test_signature_and_key_parsing(sig, pub):
    only_pqc_errors(sign.verify, DEV_SIGN.public_key, b"msg", sig)
    only_pqc_errors(sign.verify, pub, b"msg", SIG)
