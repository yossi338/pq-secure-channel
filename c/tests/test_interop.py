"""
Live interop: the C device (libpqchannel.so via ctypes) against the Python SessionServer.

Run:  make -C c test     (or: make -C c && python -m pytest -q c/tests)
Skipped when the shared library has not been built.
"""
from __future__ import annotations

import json
import os
import random
import time
from pathlib import Path

import pytest

import pqc_ctypes as P
from pqchannel import kem, session
import hashlib

from pqchannel.errors import DecryptionError, ReplayError

DEVICE_KAT = Path(__file__).resolve().parent / "kat" / "device_hello_v1.json"
KEMS = [("hybrid", None, 0x14), ("pq", "ML-KEM-768", 0x02), ("pq", "ML-KEM-1024", 0x03), ("off", None, 0x04)]
ID = b"meter-0042"


@pytest.fixture(scope="module")
def keys():
    return {sid: kem.generate_keypair(mode=mode, param=param) for mode, param, sid in KEMS}


def make_server(kp, psk=None, clock=True):
    # X25519-only keys are refused by the server unless allow_classical=True (tests only)
    return session.SessionServer(kp.private_key, device_psks={ID: psk} if psk else None,
                                 max_hello_age=300 if clock else None, allow_classical=kp.public_key[4] == 0x04)


@pytest.mark.parametrize("clock", [True, False], ids=["timestamp", "no-clock"])
@pytest.mark.parametrize("auth", ["none", "psk"])
@pytest.mark.parametrize("scheme", [k[2] for k in KEMS], ids=["x-wing", "ml-kem-768", "ml-kem-1024", "x25519"])
def test_session_both_ways(clib, keys, scheme, auth, clock):
    kp = keys[scheme]
    psk = os.urandom(32) if auth == "psk" else None
    server = make_server(kp, psk, clock)
    dev = P.Device(clib)
    hello = dev.connect(kp.public_key, ID, psk=psk, timestamp=int(time.time()) if clock else 0)
    assert hello[10] == scheme and hello[11] == (1 if psk else 0)
    assert len(hello) == clib.pqc_hello_len(kp.public_key, len(kp.public_key), len(ID))
    assert dev.rng_calls[0] == 8 and len(dev.rng_calls) == 2
    s = server.accept(hello)
    assert s.authenticated == (psk is not None) and s.session_id == dev.session_id
    assert dev.session_id != hello[2:10]                      # derived, not the hello nonce
    assert hello[12:16] == hashlib.sha256(kp.public_key).digest()[:4] == session.key_id(kp.public_key)
    with pytest.raises(ReplayError):          # a hello is accepted once
        server.accept(hello)

    topic_up, topic_down = b"dev/meter-0042/up", b"dev/meter-0042/down"
    for i, payload in enumerate([b"", b'{"kwh": 12.7}', os.urandom(1000)]):
        m = dev.seal(payload, aad=topic_up)
        assert len(m) == len(payload) + session.MESSAGE_OVERHEAD and int.from_bytes(m[10:18], "big") == i + 1
        bad = bytearray(m)
        bad[-1] ^= 1
        with pytest.raises(DecryptionError):
            server.open(bytes(bad), aad=topic_up)
        got_s, got = server.open(m, aad=topic_up)
        assert got_s is s and got == payload
        with pytest.raises(ReplayError):
            server.open(m, aad=topic_up)
    m = dev.seal(b"x", aad=topic_up)
    with pytest.raises(DecryptionError):      # wrong aad
        server.open(m, aad=topic_down)
    bad = bytearray(m)
    bad[20] ^= 0x40
    with pytest.raises(DecryptionError):
        server.open(bytes(bad), aad=topic_up)
    assert server.open(m, aad=topic_up)[1] == b"x"   # the failed attempts did not burn the counter

    for payload in [b'{"interval": 60}', b"", os.urandom(300)]:
        c = s.seal(payload, aad=topic_down)
        for pos in (len(c) - 1, 18, 9, 16):   # tag, ciphertext/tag, session id, counter (+256)
            bad = bytearray(c)
            bad[pos] ^= 0x01
            with pytest.raises(P.PQCError) as e:
                dev.open(bytes(bad), aad=topic_down)
            assert e.value.code == (P.ERR_MALFORMED if pos == 9 else P.ERR_AUTH)
        with pytest.raises(P.PQCError) as e:
            dev.open(c, aad=topic_up)
        assert e.value.code == P.ERR_AUTH
        assert dev.open(c, aad=topic_down) == payload
        with pytest.raises(P.PQCError) as e:
            dev.open(c, aad=topic_down)
        assert e.value.code == P.ERR_REPLAY
    # an up message is not a down message and vice versa
    with pytest.raises(P.PQCError) as e:
        dev.open(dev.seal(b"loop"))
    assert e.value.code == P.ERR_MALFORMED
    dev.wipe()
    assert dev.session_id is None
    with pytest.raises(P.PQCError) as e:
        dev.seal(b"after wipe")
    assert e.value.code == P.ERR_STATE


def test_replay_window_crossing(clib, keys):
    """Hundreds of messages with reordering, duplicates and drops: both windows agree with session.py."""
    kp = keys[0x14]
    psk = os.urandom(32)
    server = make_server(kp, psk)
    dev = P.Device(clib)
    s = server.accept(dev.connect(kp.public_key, ID, psk=psk, timestamp=int(time.time())))
    rng = random.Random(1234)

    # down: the Python device is the reference for the C device
    ref = session.DeviceSession(s.session_id, b"\0" * 32, b"\0" * 32)   # only its window is used
    msgs = [s.seal(i.to_bytes(4, "big"), aad=b"d") for i in range(400)]
    order = list(range(400))
    for i in range(0, 400, 10):               # local shuffles inside the window
        chunk = order[i:i + 10]
        rng.shuffle(chunk)
        order[i:i + 10] = chunk
    order += rng.sample(range(400), 60)        # duplicates and too-old ones
    rng.shuffle(order[350:])
    accepted = 0
    for k in order:
        n = int.from_bytes(msgs[k][10:18], "big")
        try:
            ref._window.check(n)
            want = True
        except ReplayError:
            want = False
        try:
            got = dev.open(msgs[k], aad=b"d") == k.to_bytes(4, "big")
        except P.PQCError as e:
            assert e.code == P.ERR_REPLAY
            got = False
        assert got == want, (k, n)
        if want:
            ref._window.mark(n)
            accepted += 1
    assert accepted >= 400 - 64

    # up: the C device's counters cross the 64-message window many times on the server
    ups = [dev.seal(i.to_bytes(4, "big"), aad=b"u") for i in range(300)]
    held = ups[:5]
    for i, m in enumerate(ups[5:], 5):
        assert server.open(m, aad=b"u")[1] == i.to_bytes(4, "big")
    for m in held:                              # now more than 64 behind: rejected as too old
        with pytest.raises(ReplayError):
            server.open(m, aad=b"u")


def test_device_auth_failures(clib, keys):
    kp = keys[0x14]
    psk = os.urandom(32)
    server = make_server(kp, psk)
    # wrong PSK: the hello tag does not verify
    hello = P.Device(clib).connect(kp.public_key, ID, psk=os.urandom(32), timestamp=int(time.time()))
    with pytest.raises(DecryptionError):
        server.accept(hello)
    # no PSK while the server requires device authentication
    # (v0.6.0: every authentication failure is the same DecryptionError, no device-id oracle)
    hello = P.Device(clib).connect(kp.public_key, ID, timestamp=int(time.time()))
    with pytest.raises(DecryptionError):
        server.accept(hello)
    # unknown device id
    hello = P.Device(clib).connect(kp.public_key, b"meter-9999", psk=psk, timestamp=int(time.time()))
    with pytest.raises(DecryptionError):
        server.accept(hello)
    # stale timestamp / no timestamp against a server that requires one
    for t in (int(time.time()) - 3600, 0):
        hello = P.Device(clib).connect(kp.public_key, ID, psk=psk, timestamp=t)
        with pytest.raises(ReplayError):
            server.accept(hello)
    # a modified hello
    hello = bytearray(P.Device(clib).connect(kp.public_key, ID, psk=psk, timestamp=int(time.time())))
    hello[100] ^= 1
    with pytest.raises(DecryptionError):
        server.accept(bytes(hello))
    # hello for another server key
    other = kem.generate_keypair()
    hello = P.Device(clib).connect(other.public_key, ID, psk=psk, timestamp=int(time.time()))
    with pytest.raises(DecryptionError):
        server.accept(hello)


def test_bad_keys_and_args(clib, keys):
    dev = P.Device(clib)
    pk = keys[0x14].public_key
    for bad, code in [(pk[:-1], P.ERR_KEY), (keys[0x14].private_key, P.ERR_KEY), (b"PQ\x01\x01\x15" + bytes(1665),
                                                                                 P.ERR_UNSUPPORTED)]:
        with pytest.raises(P.PQCError) as e:
            dev.connect(bad, ID)
        assert e.value.code == code
    with pytest.raises(P.PQCError) as e:
        dev.connect(pk, b"", psk=os.urandom(32))
    assert e.value.code == P.ERR_ARG
    with pytest.raises(P.PQCError) as e:
        dev.connect(pk, ID, psk=os.urandom(16))
    assert e.value.code == P.ERR_ARG
    with pytest.raises(P.PQCError) as e:
        P.Device(clib, rng=lambda n: b"").connect(pk, ID)
    assert e.value.code == P.ERR_RNG


@pytest.mark.skipif(not DEVICE_KAT.exists(), reason="no device vectors")
def test_device_vectors_against_python(clib):
    """c/tests/kat/device_hello_v1.json: the C device reproduces each hello byte-exact from the recorded
    RNG output, and the Python server accepts it and derives the same keys / messages."""
    doc = json.loads(DEVICE_KAT.read_text())
    h = bytes.fromhex
    for v in doc["vectors"]:
        rnd = bytearray(h(v["rng"]))

        def take(n, rnd=rnd):
            out = bytes(rnd[:n])
            del rnd[:n]
            if len(out) != n:
                raise ValueError("exhausted")
            return out
        dev = P.Device(clib, rng=take)
        psk = h(v["psk"]) if v["psk"] else None
        device_id = h(v["device_id"])
        hello = dev.connect(h(v["server_pk"]), device_id, psk=psk, timestamp=v["timestamp"])
        assert hello.hex() == v["hello"] and not rnd
        server = session.SessionServer(h(v["server_sk"]), max_hello_age=None, allow_classical=v["kem_scheme"] == 4,
                                       device_psks={device_id: psk} if psk else None)
        s = server.accept(hello)
        assert s.session_id == dev.session_id == h(v["session_id"]) and hello[12:16].hex() == v["key_id"]
        for m in v["messages"]:
            if m["direction"] == "up":
                assert dev.seal(h(m["payload"]), h(m["aad"])).hex() == m["message"]
                assert server.open(h(m["message"]), h(m["aad"]))[1].hex() == m["payload"]
            else:
                assert s.seal(h(m["payload"]), h(m["aad"])).hex() == m["message"]
                assert dev.open(h(m["message"]), h(m["aad"])).hex() == m["payload"]
