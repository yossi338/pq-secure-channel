"""Developer API: kem / sign / envelope, modes, configuration, validation and errors."""
import json
import logging

import pytest

from pqchannel import (
    ConfigurationError, DecryptionError, InvalidKeyError, InvalidSignatureError, SizeMismatchError,
    envelope, info, kem, sign,
)
from pqchannel import _schemes as S

MODES = ["off", "hybrid", "pq"]
KEM_PARAMS = ["ML-KEM-768", "ML-KEM-1024"]
SIG_PARAMS = ["ML-DSA-65", "ML-DSA-87"]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    for v in ("PQC_MODE", "PQC_KEM", "PQC_SIG", "PQC_CONFIG"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.chdir(tmp_path)  # no stray pqc.toml


def flip(b: bytes, i: int) -> bytes:
    x = bytearray(b)
    x[i] ^= 0x01
    return bytes(x)


# ---------------------------------------------------------------- defaults ---
def test_defaults_are_hybrid_768_65():
    assert kem.generate_keypair().scheme == "X-Wing"
    assert sign.generate_keypair().scheme == "Ed25519+ML-DSA-65"


def test_private_key_not_in_repr():
    kp = kem.generate_keypair()
    assert "redacted" in repr(kp) and kp.private_key.hex()[:20] not in repr(kp)


# --------------------------------------------------------------------- KEM ---
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("param", KEM_PARAMS)
def test_kem_roundtrip_and_sizes(mode, param):
    kp = kem.generate_keypair(mode=mode, param=param)
    scheme = next(s for s in S.KEM_SCHEMES.values() if s.name == kp.scheme)
    assert scheme.mode == mode
    assert len(kp.public_key) == S.HEADER_LEN + scheme.public_key_len
    assert len(kp.private_key) == S.HEADER_LEN + scheme.private_key_len
    ct, ss = kem.encapsulate(kp.public_key)
    assert len(ct) == S.HEADER_LEN + scheme.ciphertext_len and len(ss) == 32
    assert kem.decapsulate(kp.private_key, ct) == ss
    assert kem.public_key_from_private(kp.private_key) == kp.public_key


@pytest.mark.parametrize("mode", MODES)
def test_kem_bitflip_changes_secret(mode):
    kp = kem.generate_keypair(mode=mode)
    ct, ss = kem.encapsulate(kp.public_key)
    for i in (S.HEADER_LEN, len(ct) - 1):  # first and last algorithm byte
        try:
            assert kem.decapsulate(kp.private_key, flip(ct, i)) != ss
        except DecryptionError:
            pass


def test_kem_wrong_kind_and_scheme_and_size():
    kp = kem.generate_keypair()
    with pytest.raises(InvalidKeyError, match="expected a KEM public key"):
        kem.encapsulate(kp.private_key)
    with pytest.raises(SizeMismatchError):
        kem.encapsulate(kp.public_key[:-1])
    with pytest.raises(SizeMismatchError):
        kem.encapsulate(kp.public_key + b"\x00")
    with pytest.raises(InvalidKeyError):
        kem.encapsulate(b"")
    with pytest.raises(InvalidKeyError):
        kem.encapsulate("not bytes")
    other = kem.generate_keypair(mode="pq")
    ct, _ = kem.encapsulate(other.public_key)
    with pytest.raises(InvalidKeyError, match="ciphertext is for"):
        kem.decapsulate(kp.private_key, ct)


def test_kem_invalid_mlkem_public_key_rejected():
    kp = kem.generate_keypair(mode="pq")
    bad = kp.public_key[:S.HEADER_LEN] + b"\xff" * (len(kp.public_key) - S.HEADER_LEN)
    with pytest.raises(InvalidKeyError):
        kem.encapsulate(bad)


# ---------------------------------------------------------------- signature ---
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("param", SIG_PARAMS)
def test_sign_roundtrip_and_sizes(mode, param):
    kp = sign.generate_keypair(mode=mode, param=param)
    scheme = next(s for s in S.SIG_SCHEMES.values() if s.name == kp.scheme)
    sig = sign.sign(kp.private_key, b"hello", context=b"app")
    assert len(sig) == S.HEADER_LEN + scheme.signature_len
    sign.verify(kp.public_key, b"hello", sig, context=b"app")
    assert sign.is_valid(kp.public_key, b"hello", sig, context=b"app")
    assert not sign.is_valid(kp.public_key, b"hellO", sig, context=b"app")
    assert not sign.is_valid(kp.public_key, b"hello", sig, context=b"other")
    assert sign.public_key_from_private(kp.private_key) == kp.public_key


@pytest.mark.parametrize("mode", MODES)
def test_signature_every_part_bitflip_detected(mode):
    kp = sign.generate_keypair(mode=mode)
    sig = sign.sign(kp.private_key, b"msg")
    for i in (S.HEADER_LEN, S.HEADER_LEN + 63, S.HEADER_LEN + 64, len(sig) - 1):
        if i < len(sig):
            with pytest.raises(InvalidSignatureError):
                sign.verify(kp.public_key, b"msg", flip(sig, i))


def test_hybrid_signature_cannot_be_stripped():
    hybrid = sign.generate_keypair(mode="hybrid")
    sig = sign.sign(hybrid.private_key, b"msg")
    ml_part = sig[S.HEADER_LEN + 64:]
    # Build an ML-DSA-only public key from the hybrid one and try the ML-DSA half alone.
    pq_pub = S.header(S.KIND_SIG_PUBLIC, 0x22) + hybrid.public_key[S.HEADER_LEN + 32:]
    pq_sig = S.header(S.KIND_SIGNATURE, 0x22) + ml_part
    with pytest.raises(InvalidSignatureError):
        sign.verify(pq_pub, b"msg", pq_sig)


def test_signature_scheme_mismatch_and_bad_context():
    a, b = sign.generate_keypair(mode="hybrid"), sign.generate_keypair(mode="pq")
    with pytest.raises(InvalidSignatureError):
        sign.verify(b.public_key, b"m", sign.sign(a.private_key, b"m"))
    with pytest.raises(InvalidKeyError):
        sign.sign(a.private_key, b"m", context=b"x" * 256)


def test_pq_mode_is_plain_fips204():
    """In pq mode the signature is a standard ML-DSA signature verifiable by any FIPS 204 library."""
    from cryptography.hazmat.primitives.asymmetric import mldsa
    kp = sign.generate_keypair(mode="pq")
    sig = sign.sign(kp.private_key, b"interop", context=b"ctx")
    mldsa.MLDSA65PublicKey.from_public_bytes(kp.public_key[S.HEADER_LEN:]).verify(sig[S.HEADER_LEN:], b"interop", b"ctx")


# ----------------------------------------------------------------- envelope ---
@pytest.mark.parametrize("mode", MODES)
def test_envelope_roundtrip_tamper_and_aad(mode):
    kp = kem.generate_keypair(mode=mode)
    sealed = envelope.seal(kp.public_key, b"top secret", aad=b"record-1001")
    assert len(sealed) == len(b"top secret") + envelope.overhead(kp.scheme)
    assert envelope.open(kp.private_key, sealed, aad=b"record-1001") == b"top secret"
    with pytest.raises(DecryptionError):
        envelope.open(kp.private_key, sealed, aad=b"record-1002")
    for i in range(S.HEADER_LEN, len(sealed), max(1, len(sealed) // 17)):
        with pytest.raises((DecryptionError, InvalidKeyError)):
            envelope.open(kp.private_key, flip(sealed, i), aad=b"record-1001")
    with pytest.raises(DecryptionError):
        envelope.open(kem.generate_keypair(mode=mode).private_key, sealed, aad=b"record-1001")
    with pytest.raises(SizeMismatchError):
        envelope.open(kp.private_key, sealed[:40])


def test_envelope_empty_and_large():
    kp = kem.generate_keypair()
    assert envelope.open(kp.private_key, envelope.seal(kp.public_key, b"")) == b""
    big = b"x" * 1_000_000
    assert envelope.open(kp.private_key, envelope.seal(kp.public_key, big)) == big


# ------------------------------------------------------------ configuration ---
def test_mode_from_env_without_code_change(monkeypatch):
    monkeypatch.setenv("PQC_MODE", "pq")
    monkeypatch.setenv("PQC_KEM", "ML-KEM-1024")
    monkeypatch.setenv("PQC_SIG", "ml-dsa-87")
    assert kem.generate_keypair().scheme == "ML-KEM-1024"
    assert sign.generate_keypair().scheme == "ML-DSA-87"
    monkeypatch.setenv("PQC_MODE", "off")
    assert kem.generate_keypair().scheme == "DHKEM-X25519"


def test_mode_from_config_files(tmp_path, monkeypatch):
    (tmp_path / "pqc.json").write_text(json.dumps({"pqc": {"mode": "pq"}}))
    assert kem.generate_keypair().scheme == "ML-KEM-768"
    cfg = tmp_path / "custom.toml"
    cfg.write_text('[pqc]\nmode = "off"\n')
    monkeypatch.setenv("PQC_CONFIG", str(cfg))
    assert sign.generate_keypair().scheme == "Ed25519"
    monkeypatch.setenv("PQC_MODE", "hybrid")  # env beats file
    assert sign.generate_keypair().scheme == "Ed25519+ML-DSA-65"
    assert kem.generate_keypair(mode="pq").scheme == "ML-KEM-768"  # argument beats env


@pytest.mark.parametrize("env,val", [("PQC_MODE", "quantum"), ("PQC_KEM", "Kyber512"), ("PQC_SIG", "RSA")])
def test_bad_configuration(monkeypatch, env, val):
    monkeypatch.setenv(env, val)
    with pytest.raises(ConfigurationError):
        kem.generate_keypair() if env != "PQC_SIG" else sign.generate_keypair()


def test_bad_config_file(tmp_path, monkeypatch):
    p = tmp_path / "x.json"
    p.write_text("{not json")
    monkeypatch.setenv("PQC_CONFIG", str(p))
    with pytest.raises(ConfigurationError):
        kem.generate_keypair()
    monkeypatch.setenv("PQC_CONFIG", str(tmp_path / "missing.json"))
    with pytest.raises(ConfigurationError):
        kem.generate_keypair()


def test_off_mode_logs_warning(caplog, monkeypatch):
    import pqchannel.config as c
    monkeypatch.setattr(c, "_warned_off", False)
    with caplog.at_level(logging.WARNING, logger="pqchannel.config"):
        kem.generate_keypair(mode="off")
    assert "DISABLED" in caplog.text


def test_same_caller_code_in_every_mode(monkeypatch):
    """Acceptance criterion: switching mode needs no change in the calling code."""
    def app_code():
        k = kem.generate_keypair()
        s = sign.generate_keypair()
        sealed = envelope.seal(k.public_key, b"data")
        sig = sign.sign(s.private_key, sealed)
        sign.verify(s.public_key, sealed, sig)
        return envelope.open(k.private_key, sealed), k.scheme, s.scheme

    seen = set()
    for mode in MODES:
        monkeypatch.setenv("PQC_MODE", mode)
        out, ks, ss = app_code()
        assert out == b"data"
        seen.add((ks, ss))
    assert len(seen) == 3


# --------------------------------------------------------------- info/sizes ---
def test_sizes_table_and_describe():
    rows = {r["scheme"]: r for r in info.sizes()}
    assert rows["ML-KEM-768"]["public_key"] == 1184 and rows["ML-KEM-768"]["ciphertext_or_signature"] == 1088
    assert rows["ML-KEM-1024"]["public_key"] == 1568
    assert rows["ML-DSA-65"]["public_key"] == 1952 and rows["ML-DSA-65"]["ciphertext_or_signature"] == 3309
    assert rows["ML-DSA-87"]["ciphertext_or_signature"] == 4627
    assert rows["X-Wing"]["public_key"] == 1216 and rows["X-Wing"]["ciphertext_or_signature"] == 1120
    d = info.describe(kem.generate_keypair().public_key)
    assert d["kind"] == "KEM public key" and d["mode"] == "hybrid"


def test_errors_do_not_leak_key_material():
    kp = kem.generate_keypair(mode="pq")
    try:
        kem.decapsulate(kp.private_key[:-1], b"PQ\x01\x03\x02")
    except InvalidKeyError as exc:
        assert kp.private_key[5:15].hex() not in str(exc)
