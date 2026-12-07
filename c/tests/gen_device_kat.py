"""
Generate c/tests/kat/device_hello_v1.json: device-side known-answer vectors.

The session vectors in tests/kat/pqchannel_session_v1.json were produced with fresh randomness, so
a device cannot reproduce their hellos (it would need the KEM randomness). These vectors fix the
randomness instead: "rng" is the exact byte stream the RNG callback returns (8 bytes hello nonce,
then the KEM randomness: X-Wing eseed 64 bytes, ML-KEM m 32 bytes, DHKEM-X25519 ikmE 32 bytes).
Server keys are derived from fixed seeds. Every hello and message was produced by pqchannel-c and
is accepted / reproduced by the Python SessionServer (checked again by test_interop.py).

Run (only after a wire-format change):  make -C c && python c/tests/gen_device_kat.py
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent / "src"))

import pqc_ctypes as P  # noqa: E402
from pqchannel import _schemes as S  # noqa: E402
from pqchannel import kem, session  # noqa: E402

OUT = HERE / "kat" / "device_hello_v1.json"
T = 1764950400


def stream(label: str, n: int) -> bytes:
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"pqchannel-c device kat {label} {i}".encode()).digest()
        i += 1
    return out[:n]


def vector(lib, name, scheme_id, sk_len, rand_len, device_id, psk, timestamp):
    sk = S.header(S.KIND_KEM_PRIVATE, scheme_id) + stream(name + " sk", sk_len)
    pk = kem.public_key_from_private(sk)
    psk_b = stream(name + " psk", 32) if psk else None
    rnd = stream(name + " rng", 8 + rand_len)
    pos = [0]

    def take(n):
        out = rnd[pos[0]:pos[0] + n]
        pos[0] += n
        return out
    dev = P.Device(lib, rng=take)
    hello = dev.connect(pk, device_id, psk=psk_b, timestamp=timestamp)
    assert pos[0] == len(rnd)
    server = session.SessionServer(sk, max_hello_age=None, device_psks={device_id: psk_b} if psk else None,
                                   allow_classical=scheme_id == 0x04)
    s = server.accept(hello)
    assert s.session_id == dev.session_id and hello[12:16] == session.key_id(pk)
    msgs = []
    for payload, aad in ((b"", b""), (b'{"kwh": 12.7}', b"dev/" + device_id + b"/up"), (stream(name + " p", 100), b"")):
        m = dev.seal(payload, aad)
        assert server.open(m, aad)[1] == payload
        msgs.append({"direction": "up", "counter": int.from_bytes(m[10:18], "big"), "aad": aad.hex(),
                     "payload": payload.hex(), "message": m.hex()})
    for payload, aad in ((b'{"interval": 60}', b"dev/" + device_id + b"/down"), (b"\x00" * 7, b"x")):
        m = s.seal(payload, aad)
        assert dev.open(m, aad) == payload
        msgs.append({"direction": "down", "counter": int.from_bytes(m[10:18], "big"), "aad": aad.hex(),
                     "payload": payload.hex(), "message": m.hex()})
    return {"name": name, "kem_scheme": scheme_id, "auth": "psk" if psk else "none", "timestamp": timestamp,
            "server_sk": sk.hex(), "server_pk": pk.hex(), "device_id": device_id.hex(),
            "psk": psk_b.hex() if psk_b else None, "rng": rnd.hex(), "hello_nonce": hello[2:10].hex(),
            "key_id": hello[12:16].hex(), "session_id": s.session_id.hex(), "hello": hello.hex(), "messages": msgs}


def main():
    lib = P.load()
    vectors = [
        vector(lib, "x-wing, no device auth", 0x14, 32, 64, b"meter-0042", False, T),
        vector(lib, "x-wing, psk", 0x14, 32, 64, b"meter-0042", True, T),
        vector(lib, "x-wing, psk, no clock", 0x14, 32, 64, b"sensor-7", True, 0),
        vector(lib, "ml-kem-768, psk", 0x02, 64, 32, b"meter-0042", True, T),
        vector(lib, "ml-kem-1024, psk", 0x03, 64, 32, b"meter-0042", True, T),
        vector(lib, "dhkem-x25519, no device auth", 0x04, 32, 32, b"", False, T),
    ]
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps({
        "description": "Device-side vectors for pqchannel session v1 with fixed randomness: 'rng' is the byte "
                       "stream returned by the RNG callback (hello nonce 8 bytes, then the KEM randomness). Wire format "
                       "v0.6.0 (key_id in the hello, derived session id). "
                       "Produced by pqchannel-c, accepted by the Python SessionServer. Hex strings.",
        "vectors": vectors}, indent=1) + "\n")
    print(f"wrote {len(vectors)} vectors to {OUT}")


if __name__ == "__main__":
    main()
