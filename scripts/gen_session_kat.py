"""
Generate tests/kat/pqchannel_session_v1.json: known-answer vectors for docs/PROTOCOL_SESSION.md.

Other implementations (C for microcontrollers, Java, Rust, ...) should, for every vector:
  1. parse the hello, run HPKE setup as the recipient with server_sk (and psk / psk_id = device_id
     when auth = psk), and get exactly k_up and k_down;
  2. verify the hello tag (and the signature, when present, against device_sign_pk);
  3. decrypt every message and get its payload;
  4. encrypt every payload with the given key, counter and aad and get exactly the same message bytes.

Run:  python scripts/gen_session_kat.py      (vectors are regenerated with fresh randomness;
the committed file is the reference, do not regenerate it without a wire-format change)

      python scripts/gen_session_kat.py --fs  writes tests/kat/pqchannel_session_fs_v1.json instead:
      the forward-secret handshake (section 4a), with the device's ephemeral private key recorded so an
      implementation can also check the ack (derive ctx2 from enc2 + eph_sk and fs_psk from ctx1).
"""
from __future__ import annotations

import json
import os
import pathlib

from pqchannel import _schemes as S
from pqchannel import kem, session, sign
from pqchannel.envelope import suite_for

OUT = pathlib.Path(__file__).resolve().parent.parent / "tests" / "kat" / "pqchannel_session_v1.json"
OUT_FS = OUT.with_name("pqchannel_session_fs_v1.json")
T = 1764950400  # fixed timestamp (2025-12-05T16:00:00Z); 0 is used in one vector (no clock)


def keys_of(hello: bytes, server_sk: bytes, psk: bytes | None) -> tuple[bytes, bytes]:
    scheme, sk = S.parse(server_sk, S.KIND_KEM_PRIVATE, S.KEM_SCHEMES, lambda s: s.private_key_len)
    fixed = session._HELLO_FIXED
    id_len = hello[fixed - 1]
    enc_start = fixed + id_len
    prefix, enc = hello[:enc_start], hello[enc_start:enc_start + scheme.ciphertext_len]
    extra = {"psk": psk, "psk_id": hello[fixed:enc_start]} if psk else {}
    ctx = suite_for(scheme).setup_recipient(enc, sk, info=session.INFO + prefix, **extra)
    return ctx.export(session.EXP_UP, 32), ctx.export(session.EXP_DOWN, 32), ctx.export(session.EXP_SID, 8)


def vector(name: str, mode: str, device_id: bytes, psk: bool, signed: bool, timestamp: int) -> dict:
    server = kem.generate_keypair(mode=mode)
    classical = mode == "off"
    p = os.urandom(32) if psk else None
    dk = sign.generate_keypair() if signed else None
    dev, hello = session.DeviceSession.connect(server.public_key, device_id, psk=p,
                                               signing_key=dk.private_key if dk else None,
                                               timestamp=timestamp if timestamp else False,
                                               allow_classical=classical)
    k_up, k_down, sid = keys_of(hello, server.private_key, p)
    srv = session.SessionServer(server.private_key, max_hello_age=None, allow_classical=classical,
                                device_psks={device_id: p} if p else None,
                                device_keys={device_id: dk.public_key} if dk else None)
    s = srv.accept(hello)
    assert s.session_id == sid
    msgs = []
    for payload, aad in ((b"", b""), (b'{"kwh": 12.7}', b"dev/" + device_id + b"/up"), (os.urandom(100), b"")):
        m = dev.seal(payload, aad=aad)
        msgs.append({"direction": "up", "counter": int.from_bytes(m[10:18], "big"), "aad": aad.hex(),
                     "payload": payload.hex(), "message": m.hex()})
        assert srv.open(m, aad=aad)[1] == payload
    for payload, aad in ((b'{"interval": 60}', b"dev/" + device_id + b"/down"), (b"\x00" * 7, b"x")):
        m = s.seal(payload, aad=aad)
        msgs.append({"direction": "down", "counter": int.from_bytes(m[10:18], "big"), "aad": aad.hex(),
                     "payload": payload.hex(), "message": m.hex()})
        assert dev.open(m, aad=aad) == payload
    return {
        "name": name, "kem_mode": mode, "kem_scheme": hello[10], "auth": "psk" if psk else "none",
        "signed": signed, "timestamp": int.from_bytes(hello[session._HELLO_FIXED - 9:session._HELLO_FIXED - 1], "big"),
        "key_id": hello[12:16].hex(),
        "server_sk": server.private_key.hex(), "server_pk": server.public_key.hex(),
        "device_id": device_id.hex(), "psk": p.hex() if p else None,
        "device_sign_pk": dk.public_key.hex() if dk else None,
        "hello_nonce": hello[2:10].hex(), "session_id": sid.hex(), "hello": hello.hex(),
        "k_up": k_up.hex(), "k_down": k_down.hex(), "messages": msgs,
    }


def vector_fs(name: str, mode: str, device_id: bytes, psk: bool, signed: bool, timestamp: int) -> dict:
    server = kem.generate_keypair(mode=mode)
    p = os.urandom(32) if psk else None
    dk = sign.generate_keypair() if signed else None
    hs, hello = session.DeviceHandshake.start(server.public_key, device_id, psk=p,
                                              signing_key=dk.private_key if dk else None,
                                              timestamp=timestamp if timestamp else False)
    eph_sk = hs._eph_sk                    # recorded for the vector only; a device never exports it
    srv = session.SessionServer(server.private_key, max_hello_age=None,
                                device_psks={device_id: p} if p else None,
                                device_keys={device_id: dk.public_key} if dk else None)
    s = srv.accept(hello)
    dev = hs.finish(s.ack)
    msgs = []
    for payload, aad in ((b'{"kwh": 12.7}', b"dev/" + device_id + b"/up"), (os.urandom(50), b"")):
        m = dev.seal(payload, aad=aad)
        msgs.append({"direction": "up", "counter": int.from_bytes(m[10:18], "big"), "aad": aad.hex(),
                     "payload": payload.hex(), "message": m.hex()})
        assert srv.open(m, aad=aad)[1] == payload
    for payload, aad in ((b'{"interval": 60}', b"dev/" + device_id + b"/down"),):
        m = s.seal(payload, aad=aad)
        msgs.append({"direction": "down", "counter": int.from_bytes(m[10:18], "big"), "aad": aad.hex(),
                     "payload": payload.hex(), "message": m.hex()})
        assert dev.open(m, aad=aad) == payload
    return {
        "name": name, "kem_mode": mode, "kem_scheme": hello[10], "auth": "psk" if psk else "none",
        "signed": signed, "timestamp": timestamp, "key_id": hello[12:16].hex(),
        "server_sk": server.private_key.hex(), "server_pk": server.public_key.hex(),
        "device_id": device_id.hex(), "psk": p.hex() if p else None,
        "device_sign_pk": dk.public_key.hex() if dk else None,
        "eph_sk": eph_sk.hex(), "hello_id": hs.hello_id.hex(), "hello": hello.hex(), "ack": s.ack.hex(),
        "session_id": s.session_id.hex(), "messages": msgs,
    }


def main_fs() -> None:
    vectors = [
        vector_fs("x-wing, no device auth", "hybrid", b"meter-0042", False, False, T),
        vector_fs("x-wing, psk", "hybrid", b"meter-0042", True, False, T),
        vector_fs("x-wing, psk, no clock", "hybrid", b"sensor-7", True, False, 0),
        vector_fs("x-wing, signed (ed25519+ml-dsa-65)", "hybrid", b"meter-0042", False, True, T),
        vector_fs("ml-kem-768 only (pq), psk", "pq", b"meter-0042", True, False, T),
    ]
    OUT_FS.write_text(json.dumps({
        "description": "Known-answer vectors for the pqchannel forward-secret session handshake "
                       "(docs/PROTOCOL_SESSION.md section 4a). eph_sk is the device's ephemeral private key "
                       "(raw), recorded only so the ack can be checked. All byte strings are hex.",
        "info_prefix": session.INFO.hex(), "info_fs_prefix": session.INFO_FS.hex(),
        "export_up": session.EXP_UP.hex(), "export_down": session.EXP_DOWN.hex(),
        "export_session_id": session.EXP_SID.hex(), "export_fs_psk": session.EXP_FS_PSK.hex(),
        "fs_psk_id": session.FS_PSK_ID.hex(), "vectors": vectors}, indent=1) + "\n")
    print(f"wrote {len(vectors)} vectors to {OUT_FS}")


def main() -> None:
    vectors = [
        vector("x-wing, no device auth", "hybrid", b"meter-0042", False, False, T),
        vector("x-wing, psk", "hybrid", b"meter-0042", True, False, T),
        vector("x-wing, signed (ed25519+ml-dsa-65)", "hybrid", b"meter-0042", False, True, T),
        vector("x-wing, psk, no clock", "hybrid", b"sensor-7", True, False, 0),
        vector("ml-kem only (pq), psk", "pq", b"meter-0042", True, False, T),
        vector("x25519 only (off), no device auth", "off", b"", False, False, T),
    ]
    OUT.write_text(json.dumps({
        "description": "Known-answer vectors for pqchannel session v1 (docs/PROTOCOL_SESSION.md). "
                       "Keys use pqchannel's 5-byte key header. All byte strings are hex.",
        "info_prefix": session.INFO.hex(), "export_up": session.EXP_UP.hex(),
        "export_down": session.EXP_DOWN.hex(), "export_session_id": session.EXP_SID.hex(),
        "vectors": vectors}, indent=1) + "\n")
    print(f"wrote {len(vectors)} vectors to {OUT}")


if __name__ == "__main__":
    import sys
    main_fs() if "--fs" in sys.argv[1:] else main()
