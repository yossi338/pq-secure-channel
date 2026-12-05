"""Compact PQ sessions for IoT / messaging (pqchannel.session)."""
import threading
import time

import pytest

from pqchannel import kem, session, sign
from pqchannel.errors import DecryptionError, InvalidSignatureError, ReplayError


@pytest.fixture(scope="module")
def server_keys():
    return kem.generate_keypair()


def flip(b: bytes, i: int) -> bytes:
    return b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]


def test_roundtrip_both_directions(server_keys):
    srv = session.SessionServer(server_keys.private_key)
    dev, hello = session.DeviceSession.connect(server_keys.public_key, device_id=b"meter-0042")
    s = srv.accept(hello)
    assert s.device_id == b"meter-0042" and not s.authenticated

    up = dev.seal(b'{"kwh": 12.7}', aad=b"dev/meter-0042/up")
    s2, data = srv.open(up, aad=b"dev/meter-0042/up")
    assert s2 is s and data == b'{"kwh": 12.7}'

    down = s.seal(b'{"interval": 60}', aad=b"dev/meter-0042/down")
    assert dev.open(down, aad=b"dev/meter-0042/down") == b'{"interval": 60}'


@pytest.mark.parametrize("mode", ["hybrid", "pq", "off"])
def test_all_modes(mode):
    keys = kem.generate_keypair(mode=mode)
    srv = session.SessionServer(keys.private_key)
    dev, hello = session.DeviceSession.connect(keys.public_key, b"d")
    s = srv.accept(hello)
    assert srv.open(dev.seal(b"x"))[1] == b"x"
    assert dev.open(s.seal(b"y")) == b"y"


def test_message_overhead_is_small(server_keys):
    srv = session.SessionServer(server_keys.private_key)
    dev, hello = session.DeviceSession.connect(server_keys.public_key, b"d")
    srv.accept(hello)
    assert len(hello) < 1300                                  # X-Wing: one-time cost
    for n in (0, 1, 21, 500):
        assert len(dev.seal(b"a" * n)) == n + session.MESSAGE_OVERHEAD == n + 34


def test_payload_not_on_the_wire(server_keys):
    srv = session.SessionServer(server_keys.private_key)
    dev, hello = session.DeviceSession.connect(server_keys.public_key, b"d")
    srv.accept(hello)
    secret = b"patient 77 glucose 5.4"
    assert secret not in dev.seal(secret) and secret not in hello


def test_tampering_and_wrong_aad_rejected(server_keys):
    srv = session.SessionServer(server_keys.private_key)
    dev, hello = session.DeviceSession.connect(server_keys.public_key, b"d")
    srv.accept(hello)
    msg = dev.seal(b"open valve 3", aad=b"topic/a")
    for i in range(len(msg)):
        with pytest.raises((DecryptionError, ReplayError, session.UnknownSessionError)):
            srv.open(flip(msg, i), aad=b"topic/a")
    with pytest.raises(DecryptionError):
        srv.open(msg, aad=b"topic/b")
    assert srv.open(msg, aad=b"topic/a")[1] == b"open valve 3"


def test_tampered_hello_rejected(server_keys):
    srv = session.SessionServer(server_keys.private_key)
    _, hello = session.DeviceSession.connect(server_keys.public_key, b"device-1")
    for i in list(range(0, 40)) + list(range(len(hello) - 40, len(hello))):
        with pytest.raises((DecryptionError, ReplayError, InvalidSignatureError)):
            srv.accept(flip(hello, i))
    srv.accept(hello)


def test_duplicates_and_old_messages_rejected_reordering_ok(server_keys):
    srv = session.SessionServer(server_keys.private_key)
    dev, hello = session.DeviceSession.connect(server_keys.public_key, b"d")
    srv.accept(hello)
    msgs = [dev.seal(str(i).encode()) for i in range(200)]
    # moderate reordering inside the window is fine
    for i in (5, 3, 4, 0, 1, 2, 6):
        assert srv.open(msgs[i])[1] == str(i).encode()
    with pytest.raises(ReplayError):                     # MQTT QoS 1 redelivery
        srv.open(msgs[4])
    assert srv.open(msgs[150])[1] == b"150"
    with pytest.raises(ReplayError):                     # older than the 64-message window
        srv.open(msgs[50])
    assert srv.open(msgs[120])[1] == b"120"              # inside the window
    with pytest.raises(ReplayError):
        srv.open(msgs[120])


def test_hello_replay_and_age(server_keys):
    srv = session.SessionServer(server_keys.private_key)
    _, hello = session.DeviceSession.connect(server_keys.public_key, b"d")
    s = srv.accept(hello)
    with pytest.raises(ReplayError):
        srv.accept(hello)
    srv.close(s.session_id)
    with pytest.raises(ReplayError):                     # still remembered after the session is gone
        srv.accept(hello)

    _, no_time = session.DeviceSession.connect(server_keys.public_key, b"d", timestamp=False)
    with pytest.raises(ReplayError):
        srv.accept(no_time)
    session.SessionServer(server_keys.private_key, max_hello_age=None).accept(no_time)

    old = bytearray(session.DeviceSession.connect(server_keys.public_key, b"d")[1])
    old[12:20] = (int(time.time()) - 3600).to_bytes(8, "big")
    with pytest.raises((ReplayError, DecryptionError)):  # old timestamp (and it is authenticated)
        srv.accept(bytes(old))


def test_wrong_server_key_cannot_decrypt(server_keys):
    other = kem.generate_keypair()
    _, hello = session.DeviceSession.connect(server_keys.public_key, b"d")
    with pytest.raises(DecryptionError):
        session.SessionServer(other.private_key).accept(hello)


def test_device_authentication(server_keys):
    dev_key = sign.generate_keypair()
    srv = session.SessionServer(server_keys.private_key, device_keys={b"meter-1": dev_key.public_key})

    _, hello = session.DeviceSession.connect(server_keys.public_key, b"meter-1", signing_key=dev_key.private_key)
    assert srv.accept(hello).authenticated

    _, unsigned = session.DeviceSession.connect(server_keys.public_key, b"meter-1")
    with pytest.raises(InvalidSignatureError):
        srv.accept(unsigned)

    imposter = sign.generate_keypair()
    _, forged = session.DeviceSession.connect(server_keys.public_key, b"meter-1", signing_key=imposter.private_key)
    with pytest.raises(InvalidSignatureError):
        srv.accept(forged)

    _, unknown = session.DeviceSession.connect(server_keys.public_key, b"meter-2", signing_key=dev_key.private_key)
    with pytest.raises(InvalidSignatureError):
        srv.accept(unknown)

    # a device cannot claim another device's id with its own valid signature
    _, renamed = session.DeviceSession.connect(server_keys.public_key, b"meter-2", signing_key=dev_key.private_key)
    with pytest.raises(InvalidSignatureError):
        srv.accept(renamed)


def test_messages_bound_to_session_and_direction(server_keys):
    srv = session.SessionServer(server_keys.private_key)
    dev1, h1 = session.DeviceSession.connect(server_keys.public_key, b"a")
    dev2, h2 = session.DeviceSession.connect(server_keys.public_key, b"b")
    s1, s2 = srv.accept(h1), srv.accept(h2)
    up = dev1.seal(b"x")
    with pytest.raises(DecryptionError):
        s2.open(up)                                       # other session
    with pytest.raises(DecryptionError):
        dev1.open(up)                                     # reflected back to the device
    down = s1.seal(b"cmd")
    with pytest.raises(DecryptionError):
        dev2.open(down)


def test_unknown_session_asks_for_new_hello(server_keys):
    srv = session.SessionServer(server_keys.private_key)
    dev, hello = session.DeviceSession.connect(server_keys.public_key, b"d")
    with pytest.raises(session.UnknownSessionError):
        srv.open(dev.seal(b"x"))


def test_max_sessions_evicts_oldest(server_keys):
    srv = session.SessionServer(server_keys.private_key, max_sessions=3)
    devs = []
    for i in range(5):
        d, h = session.DeviceSession.connect(server_keys.public_key, bytes([i]))
        srv.accept(h)
        devs.append(d)
    assert len(srv) == 3
    with pytest.raises(session.UnknownSessionError):
        srv.open(devs[0].seal(b"x"))
    assert srv.open(devs[4].seal(b"x"))[1] == b"x"


def test_concurrent_senders_never_reuse_counters(server_keys):
    srv = session.SessionServer(server_keys.private_key)
    dev, hello = session.DeviceSession.connect(server_keys.public_key, b"d")
    srv.accept(hello)
    out, lock = [], threading.Lock()

    def worker():
        for _ in range(50):
            m = dev.seal(b"p")
            with lock:
                out.append(m)

    ts = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    counters = {m[10:18] for m in out}
    assert len(counters) == len(out) == 400


def test_psk_device_authentication_keeps_hello_small(server_keys):
    import os
    psk = os.urandom(32)
    srv = session.SessionServer(server_keys.private_key, device_psks={b"meter-1": psk})

    dev, hello = session.DeviceSession.connect(server_keys.public_key, b"meter-1", psk=psk)
    s = srv.accept(hello)
    assert s.authenticated and len(hello) < 1300
    assert srv.open(dev.seal(b"x"))[1] == b"x" and dev.open(s.seal(b"y")) == b"y"

    _, wrong = session.DeviceSession.connect(server_keys.public_key, b"meter-1", psk=os.urandom(32))
    with pytest.raises(DecryptionError):
        srv.accept(wrong)
    _, unknown = session.DeviceSession.connect(server_keys.public_key, b"meter-9", psk=psk)
    with pytest.raises(InvalidSignatureError):
        srv.accept(unknown)
    _, none = session.DeviceSession.connect(server_keys.public_key, b"meter-1")
    with pytest.raises(InvalidSignatureError):
        srv.accept(none)
    # flipping the auth byte to "none" breaks the hello (it is bound into the key schedule)
    downgraded = bytearray(session.DeviceSession.connect(server_keys.public_key, b"meter-1", psk=psk)[1])
    downgraded[11] = 0
    with pytest.raises((DecryptionError, InvalidSignatureError)):
        session.SessionServer(server_keys.private_key, require_device_auth=False).accept(bytes(downgraded))


def test_psk_and_signature_together_and_lookup_functions(server_keys):
    import os
    psk, dk = os.urandom(32), sign.generate_keypair()
    srv = session.SessionServer(server_keys.private_key,
                                device_psks=lambda i: psk if i == b"m" else None,
                                device_keys=lambda i: dk.public_key if i == b"m" else None)
    _, hello = session.DeviceSession.connect(server_keys.public_key, b"m", psk=psk, signing_key=dk.private_key)
    assert srv.accept(hello).authenticated


def test_psk_argument_checks(server_keys):
    with pytest.raises(Exception):
        session.DeviceSession.connect(server_keys.public_key, b"m", psk=b"short")
    with pytest.raises(Exception):
        session.DeviceSession.connect(server_keys.public_key, b"", psk=b"k" * 32)
