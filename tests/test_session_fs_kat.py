"""
Known-answer vectors for the forward-secret session handshake (tests/kat/pqchannel_session_fs_v1.json).

test_spec_rederivation implements both receive sides from docs/PROTOCOL_SESSION.md section 4a using only
HPKE and AES-GCM (no session code): the server side of the hello with server_sk, then the device side
of the ack with the recorded ephemeral private key. Other implementations should pass the same checks.
"""
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pqchannel import _schemes as S
from pqchannel import session, sign
from pqchannel.envelope import suite_for

DOC = json.loads((Path(__file__).parent / "kat" / "pqchannel_session_fs_v1.json").read_text())
VECTORS = DOC["vectors"]
h = bytes.fromhex


def nonce(counter: int) -> bytes:
    return bytes(4) + counter.to_bytes(8, "big")


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: v["name"])
def test_spec_rederivation(v):
    hello, ack = h(v["hello"]), h(v["ack"])
    # hello_fs = 0x01 | 0x04 | nonce(8) | kem_scheme | auth | key_id(4) | t(8) | id_len | device_id | eph_pk | enc | tag | [sig]
    assert hello[0] == 0x01 and hello[1] == 0x04
    assert hello[10] == v["kem_scheme"] and hello[11] == (1 if v["auth"] == "psk" else 0)
    assert hello[12:16] == hashlib.sha256(h(v["server_pk"])).digest()[:4]
    assert int.from_bytes(hello[16:24], "big") == v["timestamp"]
    id_len = hello[24]
    device_id = hello[25:25 + id_len]
    assert device_id.hex() == v["device_id"]
    scheme, sk = S.parse(h(v["server_sk"]), S.KIND_KEM_PRIVATE, S.KEM_SCHEMES, lambda s: s.private_key_len)
    suite = suite_for(scheme)
    eph_start = 25 + id_len
    enc_start = eph_start + scheme.public_key_len
    enc_end = enc_start + scheme.ciphertext_len
    tag_end = enc_end + 16
    eph_pk = hello[eph_start:enc_start]
    assert suite.kem.public_key(h(v["eph_sk"])) == eph_pk

    # ctx1: as in section 4, prefix includes eph_pk
    psk = {"psk": h(v["psk"]), "psk_id": device_id} if v["psk"] else {}
    ctx1 = suite.setup_recipient(hello[enc_start:enc_end], sk, info=h(DOC["info_prefix"]) + hello[:enc_start], **psk)
    k1 = ctx1.export(h(DOC["export_up"]), 32)
    hello_id = ctx1.export(h(DOC["export_session_id"]), 8)
    fs_psk = ctx1.export(h(DOC["export_fs_psk"]), 32)
    assert hello_id.hex() == v["hello_id"]
    assert AESGCM(k1).decrypt(nonce(0), hello[enc_end:tag_end], hello[:enc_end]) == b""
    signature = hello[tag_end:]
    assert bool(signature) == v["signed"]
    if signature:
        sign.verify(h(v["device_sign_pk"]), hello[:tag_end], signature, context=b"pqchannel session hello v1")

    # ack = 0x01 | 0x05 | hello_id(8) | enc2 | tag2(16); device side with eph_sk
    assert ack[0] == 0x01 and ack[1] == 0x05 and ack[2:10] == hello_id
    assert len(ack) == 10 + scheme.ciphertext_len + 16
    ctx2 = suite.setup_recipient(ack[10:-16], h(v["eph_sk"]), info=h(DOC["info_fs_prefix"]) + hello[:tag_end],
                                 psk=fs_psk, psk_id=h(DOC["fs_psk_id"]))
    k_up, k_down = ctx2.export(h(DOC["export_up"]), 32), ctx2.export(h(DOC["export_down"]), 32)
    sid = ctx2.export(h(DOC["export_session_id"]), 8)
    assert sid.hex() == v["session_id"]
    assert AESGCM(k_down).decrypt(nonce(0), ack[-16:], ack[:-16]) == b""

    for m in v["messages"]:
        msg = h(m["message"])
        typ, key = (0x02, k_up) if m["direction"] == "up" else (0x03, k_down)
        assert msg[0] == 1 and msg[1] == typ and msg[2:10] == sid
        n = int.from_bytes(msg[10:18], "big")
        assert n == m["counter"] and n >= 1
        aad = msg[:18] + h(m["aad"])
        assert AESGCM(key).decrypt(nonce(n), msg[18:], aad).hex() == m["payload"]
        assert msg[:18] + AESGCM(key).encrypt(nonce(n), h(m["payload"]), aad) == msg


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: v["name"])
def test_library_accepts_vectors(v):
    """pqchannel.session as the server accepts each hello, and a device handshake restored with
    the recorded ephemeral key accepts each ack and opens the down messages."""
    device_id = h(v["device_id"])
    srv = session.SessionServer(h(v["server_sk"]), max_hello_age=None,
                                device_psks={device_id: h(v["psk"])} if v["psk"] else None,
                                device_keys={device_id: h(v["device_sign_pk"])} if v["device_sign_pk"] else None)
    hello = h(v["hello"])
    s = srv.accept(hello)
    assert s.forward_secret and s.ack != h(v["ack"])     # fresh enc2 each time

    scheme = S.KEM_SCHEMES[v["kem_scheme"]]
    # rebuild the device's handshake state from the vector (hello_id and fs_psk from ctx1 via server_sk)
    _, sk = S.parse(h(v["server_sk"]), S.KIND_KEM_PRIVATE, S.KEM_SCHEMES, lambda s_: s_.private_key_len)
    id_len = hello[24]
    enc_start = 25 + id_len + scheme.public_key_len
    psk = {"psk": h(v["psk"]), "psk_id": device_id} if v["psk"] else {}
    ctx1 = suite_for(scheme).setup_recipient(hello[enc_start:enc_start + scheme.ciphertext_len], sk,
                                             info=session.INFO + hello[:enc_start], **psk)
    hs = session.DeviceHandshake(scheme, h(v["eph_sk"]), ctx1.export(session.EXP_SID, 8),
                                 ctx1.export(session.EXP_FS_PSK, 32), hello[:session._hello_tag_end(hello, scheme)])
    dev = hs.finish(h(v["ack"]))
    assert dev.session_id.hex() == v["session_id"]
    for m in v["messages"]:
        if m["direction"] == "down":
            assert dev.open(h(m["message"]), aad=h(m["aad"])).hex() == m["payload"]
