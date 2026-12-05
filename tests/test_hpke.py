"""HPKE / X-Wing: official test vectors and byte-for-byte cross-checks against pyca's own HPKE."""
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hpke as P
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

from pqchannel import hpke
from pqchannel.errors import DecryptionError, InvalidKeyError

KAT = Path(__file__).parent / "kat"
RFC9180 = json.loads((KAT / "hpke_rfc9180_x25519.json").read_text())["vectors"]
XWING = json.loads((KAT / "xwing.json").read_text())["vectors"]
h = bytes.fromhex


@pytest.mark.parametrize("v", RFC9180, ids=lambda v: f"mode{v['mode']}-kdf{v['kdf_id']}-aead{v['aead_id']}")
def test_rfc9180_vectors(v):
    suite = hpke.Suite(hpke.KEM_X25519, hpke.kdf_by_id(v["kdf_id"]), hpke.aead_by_id(v["aead_id"]))
    assert hpke.KEM_X25519.public_key(h(v["skRm"])).hex() == v["pkRm"]
    ss, enc = hpke.KEM_X25519.encap(h(v["pkRm"]), _ephemeral=h(v["skEm"]))
    assert enc.hex() == v["enc"] and ss.hex() == v["shared_secret"]
    psk = {"psk": h(v["psk"]), "psk_id": h(v["psk_id"])} if v["mode"] == 1 else {}
    sender = suite.key_schedule(ss, h(v["info"]), **psk)
    recipient = suite.setup_recipient(enc, h(v["skRm"]), h(v["info"]), **psk)
    assert recipient._key.hex() == v["key"] and recipient._base_nonce.hex() == v["base_nonce"]
    assert recipient._exporter_secret.hex() == v["exporter_secret"]
    for e in v["encryptions"]:
        if suite.aead.impl is not None:
            assert sender.seal(h(e["pt"]), h(e["aad"])).hex() == e["ct"]
            assert recipient.open(h(e["ct"]), h(e["aad"])).hex() == e["pt"]
    for e in v["exports"]:
        assert recipient.export(h(e["exporter_context"]), e["L"]).hex() == e["exported_value"]


@pytest.mark.parametrize("v", XWING, ids=lambda v: v["pk"][:8])
def test_xwing_vectors(v):
    assert hpke.KEM_XWING.public_key(h(v["sk"])).hex() == v["pk"]
    assert hpke.KEM_XWING.decap(h(v["ct"]), h(v["sk"])).hex() == v["ss"]


def _pyca_private(kem, sk):
    if kem is hpke.KEM_X25519:
        return x25519.X25519PrivateKey.from_private_bytes(sk), P.KEM.X25519
    if kem is hpke.KEM_MLKEM768:
        return mlkem.MLKEM768PrivateKey.from_seed_bytes(sk), P.KEM.MLKEM768
    if kem is hpke.KEM_MLKEM1024:
        return mlkem.MLKEM1024PrivateKey.from_seed_bytes(sk), P.KEM.MLKEM1024
    if kem is hpke.KEM_MLKEM1024_P384:
        m, e = hpke.KEM_MLKEM1024_P384._split(sk)
        return P.MLKEM1024P384PrivateKey(m, e), P.KEM.MLKEM1024_P384
    m, x = hpke.KEM_XWING.expand(sk)
    return P.MLKEM768X25519PrivateKey(m, x), P.KEM.MLKEM768_X25519


AEADS = [(hpke.AEAD_AES_128_GCM, P.AEAD.AES_128_GCM), (hpke.AEAD_AES_256_GCM, P.AEAD.AES_256_GCM),
         (hpke.AEAD_CHACHA20_POLY1305, P.AEAD.CHACHA20_POLY1305)]
KDFS = [(hpke.KDF_HKDF_SHA256, P.KDF.HKDF_SHA256), (hpke.KDF_HKDF_SHA512, P.KDF.HKDF_SHA512)]


@pytest.mark.parametrize("kem", [hpke.KEM_X25519, hpke.KEM_MLKEM768, hpke.KEM_MLKEM1024, hpke.KEM_XWING,
                                 hpke.KEM_MLKEM1024_P384], ids=lambda k: k.name)
@pytest.mark.parametrize("aead", AEADS, ids=lambda a: a[0].name)
@pytest.mark.parametrize("kdf", KDFS, ids=lambda k: k[0].name)
def test_interop_with_pyca_hpke(kem, aead, kdf):
    ours = hpke.Suite(kem, kdf[0], aead[0])
    sk, pk = kem.generate()
    psk, pkem = _pyca_private(kem, sk)
    theirs = P.Suite(pkem, kdf[1], aead[1])
    assert theirs.decrypt(ours.seal(pk, b"to pyca", info=b"i"), psk, info=b"i") == b"to pyca"
    assert ours.open(sk, theirs.encrypt(b"from pyca", psk.public_key(), info=b"i"), info=b"i") == b"from pyca"


def test_context_multi_message_and_export():
    s = hpke.DEFAULT_SUITE
    sk, pk = s.kem.generate()
    enc, tx = s.setup_sender(pk, b"info")
    rx = s.setup_recipient(enc, sk, b"info")
    cts = [tx.seal(f"m{i}".encode(), b"a") for i in range(5)]
    assert [rx.open(c, b"a") for c in cts] == [f"m{i}".encode() for i in range(5)]
    assert tx.export(b"x", 48) == rx.export(b"x", 48) and tx.export(b"x", 32) != tx.export(b"y", 32)


def test_sizes():
    assert (hpke.KEM_XWING.Npk, hpke.KEM_XWING.Nenc, hpke.KEM_XWING.Nsk) == (1216, 1120, 32)
    assert P.KEM.MLKEM768_X25519.enc_length() == hpke.KEM_XWING.Nenc


@pytest.mark.parametrize("kem", [hpke.KEM_X25519, hpke.KEM_MLKEM768, hpke.KEM_XWING, hpke.KEM_MLKEM1024_P384],
                         ids=lambda k: k.name)
def test_tampering_and_wrong_key_fail(kem):
    s = hpke.Suite(kem, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES_256_GCM)
    sk, pk = kem.generate()
    sealed = bytearray(s.seal(pk, b"secret", aad=b"x"))
    with pytest.raises(DecryptionError):
        s.open(sk, bytes(sealed), aad=b"y")
    for pos in (0, kem.Nenc - 1, kem.Nenc, len(sealed) - 1):
        bad = bytearray(sealed)
        bad[pos] ^= 1
        with pytest.raises(DecryptionError):
            s.open(sk, bytes(bad), aad=b"x")
    with pytest.raises(DecryptionError):
        s.open(kem.generate()[0], bytes(sealed), aad=b"x")


def test_bad_lengths_rejected():
    with pytest.raises(InvalidKeyError):
        hpke.KEM_XWING.encap(b"\x00" * 100)
    with pytest.raises(InvalidKeyError):
        hpke.kem_by_id(0x9999)


def test_psk_mode_rules():
    kp_sk, kp_pk = hpke.KEM_X25519.generate()
    suite = hpke.Suite(hpke.KEM_X25519, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES_256_GCM)
    with pytest.raises(InvalidKeyError):
        suite.setup_sender(kp_pk, psk=b"k" * 32)               # psk without psk_id
    with pytest.raises(InvalidKeyError):
        suite.setup_sender(kp_pk, psk=b"short", psk_id=b"id")  # under 32 bytes
    enc, ctx = suite.setup_sender(kp_pk, b"i", psk=b"k" * 32, psk_id=b"id")
    ct = ctx.seal(b"m")
    with pytest.raises(DecryptionError):                       # wrong psk
        suite.setup_recipient(enc, kp_sk, b"i", psk=b"j" * 32, psk_id=b"id").open(ct)
    with pytest.raises(DecryptionError):                       # base mode cannot open psk mode
        suite.setup_recipient(enc, kp_sk, b"i").open(ct)
    assert suite.setup_recipient(enc, kp_sk, b"i", psk=b"k" * 32, psk_id=b"id").open(ct) == b"m"
