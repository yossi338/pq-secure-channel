"""Forward-secret session handshake (docs/PROTOCOL_SESSION.md section 4a)."""
import os

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pqchannel import _schemes as S
from pqchannel import kem, session, sign
from pqchannel.envelope import suite_for
from pqchannel.errors import DecryptionError, ReplayError


@pytest.fixture(scope="module")
def server_keys():
    return kem.generate_keypair()


def flip(b: bytes, i: int) -> bytes:
    return b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]


def handshake(server_keys, device_id=b"meter-0042", psk=None, **server_kw):
    srv = session.SessionServer(server_keys.private_key, device_psks={device_id: psk} if psk else None, **server_kw)
    hs, hello = session.DeviceHandshake.start(server_keys.public_key, device_id, psk=psk)
    s = srv.accept(hello)
    return srv, hs, hello, s


def test_roundtrip_and_sizes(server_keys):
    psk = os.urandom(32)
    srv, hs, hello, s = handshake(server_keys, psk=psk)
    assert hello[1] == session.T_HELLO_FS and s.forward_secret and s.authenticated
    _, one_way = session.DeviceSession.connect(server_keys.public_key, b"meter-0042", psk=psk)
    assert len(hello) == len(one_way) + 1216            # + X-Wing ephemeral public key
    assert len(s.ack) == 2 + 8 + 1120 + 16 == hs.ack_len
    dev = hs.finish(s.ack)
    up = dev.seal(b'{"kwh": 12.7}', aad=b"up")
    assert len(up) == 13 + session.MESSAGE_OVERHEAD and up[10:18] == (1).to_bytes(8, "big")
    assert srv.open(up, aad=b"up") == (s, b'{"kwh": 12.7}')
    down = s.seal(b"cmd", aad=b"down")
    assert down[10:18] == (1).to_bytes(8, "big")         # down counter 0 was the ack tag
    assert dev.open(down, aad=b"down") == b"cmd"
    assert dev.session_id == s.session_id != hs.hello_id


@pytest.mark.parametrize("mode,param", [("hybrid", None), ("pq", None), ("hybrid", "ML-KEM-1024"),
                                        ("pq", "ML-KEM-1024")])
def test_kem_modes(mode, param):
    keys = kem.generate_keypair(mode=mode, param=param)
    srv, hs, _, s = handshake(keys)
    dev = hs.finish(s.ack)
    assert srv.open(dev.seal(b"x"))[1] == b"x" and dev.open(s.seal(b"y")) == b"y"


def test_classical_only_needs_allow_classical():
    keys = kem.generate_keypair(mode="off")
    with pytest.raises(Exception):
        session.DeviceHandshake.start(keys.public_key, b"d")
    hs, hello = session.DeviceHandshake.start(keys.public_key, b"d", allow_classical=True)
    s = session.SessionServer(keys.private_key, allow_classical=True).accept(hello)
    assert hs.finish(s.ack).open(s.seal(b"z")) == b"z"


def test_session_keys_differ_from_one_way_keys(server_keys):
    """The message keys come from ctx2 only: the server key alone (ctx1) does not give them."""
    _, hs, hello, s = handshake(server_keys)
    dev = hs.finish(s.ack)
    scheme, sk = S.parse(server_keys.private_key, S.KIND_KEM_PRIVATE, S.KEM_SCHEMES, lambda x: x.private_key_len)
    fixed = session._HELLO_FIXED
    enc_start = fixed + hello[fixed - 1] + scheme.public_key_len
    ctx1 = suite_for(scheme).setup_recipient(hello[enc_start:enc_start + scheme.ciphertext_len], sk,
                                             info=session.INFO + hello[:enc_start])
    k1_up, k1_down, hid = session._derive(ctx1)
    assert hid == hs.hello_id
    up = dev.seal(b"secret")
    for k in (k1_up, k1_down):
        with pytest.raises(Exception):
            AESGCM(k).decrypt(session._nonce(1), up[18:], up[:18])


def test_ack_checks(server_keys):
    _, hs, _, s = handshake(server_keys)
    for bad in (s.ack[:-1], s.ack + b"\x00", flip(s.ack, 1), flip(s.ack, 5), flip(s.ack, 100), flip(s.ack, len(s.ack) - 1)):
        with pytest.raises(DecryptionError):
            hs.finish(bad)
    # an ack for a different hello (other handshake) is refused; the real one still works afterwards
    _, hs2, _, s2 = handshake(server_keys)
    with pytest.raises(DecryptionError):
        hs.finish(s2.ack)
    dev = hs.finish(s.ack)
    with pytest.raises(DecryptionError):                 # exactly one ack
        hs.finish(s.ack)
    assert dev.open(s.seal(b"ok")) == b"ok"


def test_ack_from_wrong_server_key_rejected(server_keys):
    """Explicit server authentication: an ack needs fs_psk, which needs the server's private key."""
    other = kem.generate_keypair()
    hs, hello = session.DeviceHandshake.start(server_keys.public_key, b"d")
    # an impostor server with another key cannot even open the hello...
    with pytest.raises(DecryptionError):
        session.SessionServer(other.private_key).accept(hello)
    # ...and an ack it builds to the device's ephemeral key with a guessed fs_psk is rejected
    scheme = S.KEM_SCHEMES[hello[10]]
    eph_start = session._HELLO_FIXED + hello[session._HELLO_FIXED - 1]
    eph_pk = hello[eph_start:eph_start + scheme.public_key_len]
    tag_end = session._hello_tag_end(hello, scheme)
    enc2, ctx2 = suite_for(scheme).setup_sender(eph_pk, info=session._fs_info(hello[:tag_end]),
                                                psk=os.urandom(32), psk_id=session.FS_PSK_ID)
    k_up, k_down, _ = session._derive(ctx2)
    body = bytes([1, session.T_ACK]) + hs.hello_id + enc2
    with pytest.raises(DecryptionError):
        hs.finish(body + AESGCM(k_down).encrypt(session._nonce(0), b"", body))


def test_ephemeral_key_is_bound_by_the_hello_tag_and_psk(server_keys):
    """Swapping eph_pk in a PSK-authenticated hello breaks its tag: an attacker cannot redirect the ack."""
    psk = os.urandom(32)
    srv, hs, hello, _ = handshake(server_keys, psk=psk)
    srv2 = session.SessionServer(server_keys.private_key, device_psks={b"meter-0042": psk})
    attacker_sk, attacker_pk = S.KEM_SCHEMES[hello[10]].hpke.generate()
    eph_start = session._HELLO_FIXED + hello[session._HELLO_FIXED - 1]
    swapped = hello[:eph_start] + attacker_pk + hello[eph_start + len(attacker_pk):]
    with pytest.raises(DecryptionError):
        srv2.accept(swapped)
    with pytest.raises(DecryptionError):
        srv2.accept(flip(hello, eph_start + 3))


def test_signed_forward_secret_hello(server_keys):
    dk = sign.generate_keypair()
    srv = session.SessionServer(server_keys.private_key, device_keys={b"d": dk.public_key})
    hs, hello = session.DeviceHandshake.start(server_keys.public_key, b"d", signing_key=dk.private_key)
    s = srv.accept(hello)
    assert s.authenticated and srv.open(hs.finish(s.ack).seal(b"m"))[1] == b"m"
    hs, hello = session.DeviceHandshake.start(server_keys.public_key, b"d", signing_key=dk.private_key)
    with pytest.raises(DecryptionError):
        srv.accept(hello[:-1] + bytes([hello[-1] ^ 1]))


def test_device_auth_failures_are_uniform(server_keys):
    psk = os.urandom(32)
    srv = session.SessionServer(server_keys.private_key, device_psks={b"known": psk})
    for dev_id, p in ((b"known", os.urandom(32)), (b"unknown", os.urandom(32))):
        _, hello = session.DeviceHandshake.start(server_keys.public_key, dev_id, psk=p)
        with pytest.raises(DecryptionError, match="^hello rejected$"):
            srv.accept(hello)
    _, hello = session.DeviceHandshake.start(server_keys.public_key, b"known")     # no auth at all
    with pytest.raises(DecryptionError, match="^hello rejected$"):
        srv.accept(hello)


def test_require_forward_secrecy(server_keys):
    srv = session.SessionServer(server_keys.private_key, require_forward_secrecy=True)
    _, one_way = session.DeviceSession.connect(server_keys.public_key, b"d")
    with pytest.raises(DecryptionError):
        srv.accept(one_way)
    hs, hello = session.DeviceHandshake.start(server_keys.public_key, b"d")
    assert srv.accept(hello).forward_secret
    # default server: both kinds; one-way sessions have no ack
    srv = session.SessionServer(server_keys.private_key)
    assert srv.accept(session.DeviceSession.connect(server_keys.public_key, b"d")[1]).ack is None


def test_replayed_hello_rejected_even_without_clock(server_keys):
    """A replayed forward-secret hello would give the attacker only useless sessions, but it must
    not be able to fill the device's quota and evict its real sessions: remembered by hello id."""
    psk = os.urandom(32)
    srv = session.SessionServer(server_keys.private_key, device_psks={b"d": psk}, max_hello_age=None,
                                max_sessions_per_device=2)
    hs, hello = session.DeviceHandshake.start(server_keys.public_key, b"d", psk=psk, timestamp=False)
    s = srv.accept(hello)
    dev = hs.finish(s.ack)
    for _ in range(5):
        with pytest.raises(ReplayError):
            srv.accept(hello)
    assert srv.open(dev.seal(b"still here"))[1] == b"still here"
    # with timestamps, as for one-way hellos
    srv = session.SessionServer(server_keys.private_key)
    hs, hello = session.DeviceHandshake.start(server_keys.public_key, b"d")
    s = srv.accept(hello)
    srv.close(s.session_id)
    with pytest.raises(ReplayError):
        srv.accept(hello)


def test_recorded_session_stays_secret_after_long_term_keys_leak(server_keys):
    """The property itself: with the server's private key and the device PSK (everything long-term),
    a recording of hello, ack and messages cannot be decrypted; the one-way session can."""
    psk = os.urandom(32)
    srv, hs, hello, s = handshake(server_keys, psk=psk)
    dev = hs.finish(s.ack)
    recorded = dev.seal(b"reading 42", aad=b"t")
    # attacker: re-runs the server with the stolen keys on the recorded hello
    thief = session.SessionServer(server_keys.private_key, device_psks={b"meter-0042": psk})
    s_thief = thief.accept(hello)       # accepted (fresh server), but with a NEW enc2 / new keys
    assert s_thief.ack != s.ack
    with pytest.raises(Exception):
        s_thief.open(recorded, aad=b"t")
    # contrast: the one-way session falls to the same thief
    dev1, hello1 = session.DeviceSession.connect(server_keys.public_key, b"meter-0042", psk=psk)
    rec1 = dev1.seal(b"reading 42", aad=b"t")
    thief1 = session.SessionServer(server_keys.private_key, device_psks={b"meter-0042": psk})
    assert thief1.accept(hello1).open(rec1, aad=b"t") == b"reading 42"


def test_invalid_ephemeral_key_rejected(server_keys):
    """An authenticated device that sends a malformed ephemeral key gets 'hello rejected', no crash."""
    scheme = S.KEM_SCHEMES[server_keys.public_key[4]]
    bad = bytes([0xFF]) * scheme.public_key_len        # ML-KEM coefficients out of range
    hello, _, _ = session._build_hello(server_keys.public_key, b"d", None, True, None, False, eph_pk=bad)
    with pytest.raises(DecryptionError):
        session.SessionServer(server_keys.private_key).accept(hello)


def test_truncated_and_garbage_hellos(server_keys):
    srv = session.SessionServer(server_keys.private_key, max_hello_age=None)
    _, hello = session.DeviceHandshake.start(server_keys.public_key, b"d")
    for n in (0, 10, 25, 30, 1000, 2000, len(hello) - 1):
        with pytest.raises((DecryptionError, ReplayError)):
            srv.accept(hello[:n])
