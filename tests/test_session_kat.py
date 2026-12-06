"""
Known-answer vectors for pqchannel session v1 (tests/kat/pqchannel_session_v1.json).

Each vector is checked twice: by an independent re-derivation written straight from
docs/PROTOCOL_SESSION.md (HPKE + AES-GCM only, no session code), and by pqchannel.session itself,
including byte-exact re-encryption. Other implementations should pass the same checks.
"""
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pqchannel import _schemes as S
from pqchannel import session, sign
from pqchannel.envelope import suite_for

DOC = json.loads((Path(__file__).parent / "kat" / "pqchannel_session_v1.json").read_text())
VECTORS = DOC["vectors"]
h = bytes.fromhex


def nonce(counter: int) -> bytes:
    return bytes(4) + counter.to_bytes(8, "big")


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: v["name"])
def test_spec_rederivation(v):
    """Implements the receive side from the spec text alone."""
    hello = h(v["hello"])
    # version | type | nonce(8) | kem_scheme | auth | key_id(4) | t(8) | id_len | device_id | enc | tag | [sig]
    assert hello[0] == 0x01 and hello[1] == 0x01 and hello[2:10].hex() == v["hello_nonce"]
    assert hello[10] == v["kem_scheme"] and hello[11] == (1 if v["auth"] == "psk" else 0)
    assert hello[12:16] == hashlib.sha256(h(v["server_pk"])).digest()[:4] and hello[12:16].hex() == v["key_id"]
    assert int.from_bytes(hello[16:24], "big") == v["timestamp"]
    id_len = hello[24]
    device_id = hello[25:25 + id_len]
    assert device_id.hex() == v["device_id"]

    scheme, sk = S.parse(h(v["server_sk"]), S.KIND_KEM_PRIVATE, S.KEM_SCHEMES, lambda s: s.private_key_len)
    enc_start = 25 + id_len
    enc_end = enc_start + scheme.ciphertext_len
    psk = {"psk": h(v["psk"]), "psk_id": device_id} if v["psk"] else {}
    ctx = suite_for(scheme).setup_recipient(hello[enc_start:enc_end], sk,
                                            info=h(DOC["info_prefix"]) + hello[:enc_start], **psk)
    k_up, k_down = ctx.export(h(DOC["export_up"]), 32), ctx.export(h(DOC["export_down"]), 32)
    sid = ctx.export(h(DOC["export_session_id"]), 8)
    assert (k_up.hex(), k_down.hex(), sid.hex()) == (v["k_up"], v["k_down"], v["session_id"])

    # key-confirmation tag: AES-256-GCM(k_up, counter 0, aad = hello up to enc end, "")
    assert AESGCM(k_up).decrypt(nonce(0), hello[enc_end:enc_end + 16], hello[:enc_end]) == b""
    signature = hello[enc_end + 16:]
    assert bool(signature) == v["signed"]
    if signature:
        sign.verify(h(v["device_sign_pk"]), hello[:enc_end + 16], signature, context=b"pqchannel session hello v1")

    for m in v["messages"]:
        msg = h(m["message"])
        typ = 0x02 if m["direction"] == "up" else 0x03
        hdr = bytes([0x01, typ]) + h(v["session_id"]) + m["counter"].to_bytes(8, "big")
        assert msg[:18] == hdr
        key = k_up if m["direction"] == "up" else k_down
        assert AESGCM(key).decrypt(nonce(m["counter"]), msg[18:], hdr + h(m["aad"])).hex() == m["payload"]
        assert hdr + AESGCM(key).encrypt(nonce(m["counter"]), h(m["payload"]), hdr + h(m["aad"])) == msg


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: v["name"])
def test_library_against_vectors(v):
    device_id = h(v["device_id"])
    srv = session.SessionServer(
        h(v["server_sk"]), max_hello_age=None, allow_classical=v["kem_mode"] == "off",
        device_psks={device_id: h(v["psk"])} if v["psk"] else None,
        device_keys={device_id: h(v["device_sign_pk"])} if v["signed"] else None)
    s = srv.accept(h(v["hello"]))
    assert s.authenticated == (v["psk"] is not None or v["signed"])
    assert s.session_id.hex() == v["session_id"]
    dev = session.DeviceSession(h(v["session_id"]), h(v["k_up"]), h(v["k_down"]))
    for m in v["messages"]:
        msg, aad = h(m["message"]), h(m["aad"])
        if m["direction"] == "up":
            assert srv.open(msg, aad=aad)[1].hex() == m["payload"]
            dev._counter = m["counter"]
            assert dev.seal(h(m["payload"]), aad=aad) == msg
        else:
            assert dev.open(msg, aad=aad).hex() == m["payload"]
            s._counter = m["counter"]
            assert s.seal(h(m["payload"]), aad=aad) == msg


def test_vectors_cover_the_variants():
    names = {(v["kem_mode"], v["auth"], v["signed"], v["timestamp"] == 0) for v in VECTORS}
    assert ("hybrid", "psk", False, False) in names and ("hybrid", "none", True, False) in names
    assert ("hybrid", "psk", False, True) in names and {v["kem_mode"] for v in VECTORS} == {"hybrid", "pq", "off"}
