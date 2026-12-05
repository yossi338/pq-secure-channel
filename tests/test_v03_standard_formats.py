"""v0.3: the developer API now emits standard HPKE objects; v0.2 objects are still readable."""
import os

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import hpke as P
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from pqchannel import _schemes as S
from pqchannel import envelope, hpke, kem
from pqchannel.errors import InvalidKeyError


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    for v in ("PQC_MODE", "PQC_KEM", "PQC_SIG", "PQC_CONFIG"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.chdir(tmp_path)


def _pyca_key(kp):
    scheme = S.KEM_SCHEMES[kp.private_key[4]]
    sk = kp.private_key[S.HEADER_LEN:]
    if scheme.hpke is hpke.KEM_XWING:
        return P.MLKEM768X25519PrivateKey(*hpke.KEM_XWING.expand(sk)), P.KEM.MLKEM768_X25519
    if scheme.hpke is hpke.KEM_MLKEM1024_P384:
        return P.MLKEM1024P384PrivateKey(*hpke.KEM_MLKEM1024_P384._split(sk)), P.KEM.MLKEM1024_P384
    if scheme.hpke is hpke.KEM_MLKEM768:
        return mlkem.MLKEM768PrivateKey.from_seed_bytes(sk), P.KEM.MLKEM768
    if scheme.hpke is hpke.KEM_MLKEM1024:
        return mlkem.MLKEM1024PrivateKey.from_seed_bytes(sk), P.KEM.MLKEM1024
    return x25519.X25519PrivateKey.from_private_bytes(sk), P.KEM.X25519


@pytest.mark.parametrize("mode", ["off", "hybrid", "pq"])
@pytest.mark.parametrize("param", ["ML-KEM-768", "ML-KEM-1024"])
def test_envelope_is_plain_hpke(mode, param):
    kp = kem.generate_keypair(mode=mode, param=param)
    key, pkem = _pyca_key(kp)
    suite = P.Suite(pkem, P.KDF.HKDF_SHA256, P.AEAD.AES_256_GCM)
    sealed = envelope.seal(kp.public_key, b"interop")
    info = envelope.INFO + sealed[:S.HEADER_LEN]
    assert suite.decrypt(sealed[S.HEADER_LEN:], key, info=info) == b"interop"   # pyca public API (aad="")
    other = suite.encrypt(b"from pyca", key.public_key(), info=info)
    assert envelope.open(kp.private_key, sealed[:S.HEADER_LEN] + other) == b"from pyca"


def test_hybrid_defaults_are_standard_kems():
    assert kem.generate_keypair(mode="hybrid", param="ML-KEM-768").scheme == "X-Wing"
    assert kem.generate_keypair(mode="hybrid", param="ML-KEM-1024").scheme == "MLKEM1024-P384"
    assert kem.generate_keypair(mode="off").scheme == "DHKEM-X25519"


def _legacy_seal(public_key: bytes, pt: bytes, aad: bytes) -> bytes:
    """The exact v0.2 envelope construction, to prove old data still opens."""
    ct_full, ss = kem.encapsulate(public_key)
    hdr = S.header(S.KIND_ENVELOPE, ct_full[4])
    ct_kem = ct_full[S.HEADER_LEN:]
    key = HKDF(algorithm=hashes.SHA384(), length=32, salt=None,
               info=b"pqchannel envelope v1\x00" + hdr + ct_kem).derive(ss)
    nonce = os.urandom(12)
    return hdr + ct_kem + nonce + AESGCM(key).encrypt(nonce, pt, hdr + ct_kem + aad)


@pytest.mark.parametrize("sid", [0x01, 0x12, 0x13])
def test_v02_objects_still_open(sid):
    kp = kem._legacy_generate(S.KEM_SCHEMES[sid])
    ct, ss = kem.encapsulate(kp.public_key)
    assert kem.decapsulate(kp.private_key, ct) == ss
    old = _legacy_seal(kp.public_key, b"written by v0.2", b"a")
    assert envelope.open(kp.private_key, old, aad=b"a") == b"written by v0.2"
    with pytest.raises(InvalidKeyError, match="read-only"):
        envelope.seal(kp.public_key, b"new data")


def test_legacy_schemes_never_generated():
    for mode in ("off", "hybrid", "pq"):
        for param in ("ML-KEM-768", "ML-KEM-1024"):
            assert not S.KEM_SCHEMES[kem.generate_keypair(mode=mode, param=param).public_key[4]].legacy
