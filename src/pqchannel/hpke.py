"""
HPKE (RFC 9180), base mode, with the post-quantum KEMs from draft-ietf-hpke-pq.

    from pqchannel import hpke

    suite = hpke.Suite(hpke.KEM_XWING, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES_256_GCM)
    sk, pk = suite.kem.generate()
    enc, ctx = suite.setup_sender(pk, info=b"app v1")
    ct = ctx.seal(b"hello", aad=b"")
    rctx = suite.setup_recipient(enc, sk, info=b"app v1")
    assert rctx.open(ct) == b"hello"
    assert ctx.export(b"label", 32) == rctx.export(b"label", 32)

Why this module exists
----------------------
``cryptography`` (pyca, >= 49) ships HPKE with the same KEMs, but only as single-shot
``Suite.encrypt/decrypt``: it exposes no HPKE context, so no ``Export()`` and no multi-message
sealing. Oblivious HTTP (RFC 9458) needs ``Export()`` for the encrypted response. This module is the
RFC 9180 key schedule (a few HKDF calls) on top of pyca's primitives (ML-KEM, X25519, AES-GCM,
ChaCha20-Poly1305, HMAC, SHA3/SHAKE). No algorithm is implemented here.

It is checked byte-for-byte against:
* the official RFC 9180 test vectors (DHKEM-X25519, every KDF/AEAD combination), incl. exports;
* the X-Wing test vectors (draft-connolly-cfrg-xwing-kem);
* pyca's own ``hpke.Suite`` in both directions, for X25519, ML-KEM-768 and MLKEM768-X25519;
* the reference ``ohttp`` Rust crate (independent HPKE implementation), in tests/test_interop_rust.py.

KEMs
----
* ``KEM_X25519``     0x0020  DHKEM(X25519, HKDF-SHA256) - classical ("off" mode)
* ``KEM_MLKEM768``   0x0041  ML-KEM-768 (FIPS 203) - "pq" mode
* ``KEM_MLKEM1024``  0x0042  ML-KEM-1024 (FIPS 203) - "pq" mode, higher security level
* ``KEM_XWING``      0x647A  MLKEM768-X25519 = X-Wing - "hybrid" mode (default)
* ``KEM_MLKEM1024_P384`` 0x0051 MLKEM1024-P384 - "hybrid" mode with ML-KEM-1024

Private key formats: X25519 = 32 raw bytes; ML-KEM = 64-byte seed d||z (FIPS 203);
X-Wing = 32-byte seed, expanded with SHAKE256 exactly as the X-Wing specification says.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from .errors import DecryptionError, InvalidKeyError, PQCError

__all__ = [
    "KEM_X25519", "KEM_MLKEM768", "KEM_MLKEM1024", "KEM_XWING", "KEM_MLKEM1024_P384", "KDF_HKDF_SHA256", "KDF_HKDF_SHA384",
    "KDF_HKDF_SHA512", "AEAD_AES_128_GCM", "AEAD_AES_256_GCM", "AEAD_CHACHA20_POLY1305", "AEAD_EXPORT_ONLY",
    "Suite", "Context", "kem_by_id", "kdf_by_id", "aead_by_id", "DEFAULT_SUITE",
]

_HPKE_V1 = b"HPKE-v1"
MODE_BASE = 0x00
MODE_PSK = 0x01


def _i2osp(n: int, w: int) -> bytes:
    return n.to_bytes(w, "big")


# --------------------------------------------------------------------------- #
# KDF
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Kdf:
    id: int
    name: str
    hash: type
    Nh: int

    def extract(self, salt: bytes, ikm: bytes) -> bytes:
        h = hmac.HMAC(salt or b"\x00" * self.Nh, self.hash())
        h.update(ikm)
        return h.finalize()

    def expand(self, prk: bytes, info: bytes, length: int) -> bytes:
        if length > 255 * self.Nh:
            raise PQCError("HKDF expand length too large")
        return HKDFExpand(self.hash(), length, info).derive(prk)

    def labeled_extract(self, suite_id: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
        return self.extract(salt, _HPKE_V1 + suite_id + label + ikm)

    def labeled_expand(self, suite_id: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
        return self.expand(prk, _i2osp(length, 2) + _HPKE_V1 + suite_id + label + info, length)


KDF_HKDF_SHA256 = Kdf(0x0001, "HKDF-SHA256", hashes.SHA256, 32)
KDF_HKDF_SHA384 = Kdf(0x0002, "HKDF-SHA384", hashes.SHA384, 48)
KDF_HKDF_SHA512 = Kdf(0x0003, "HKDF-SHA512", hashes.SHA512, 64)


# --------------------------------------------------------------------------- #
# AEAD
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Aead:
    id: int
    name: str
    Nk: int
    Nn: int
    Nt: int
    impl: type | None

    def seal(self, key: bytes, nonce: bytes, aad: bytes, pt: bytes) -> bytes:
        if self.impl is None:
            raise PQCError("export-only HPKE context cannot seal")
        return self.impl(key).encrypt(nonce, pt, aad)

    def open(self, key: bytes, nonce: bytes, aad: bytes, ct: bytes) -> bytes:
        if self.impl is None:
            raise PQCError("export-only HPKE context cannot open")
        try:
            return self.impl(key).decrypt(nonce, ct, aad)
        except InvalidTag:
            raise DecryptionError("HPKE authentication failed (modified data, wrong key or wrong aad)") from None


AEAD_AES_128_GCM = Aead(0x0001, "AES-128-GCM", 16, 12, 16, AESGCM)
AEAD_AES_256_GCM = Aead(0x0002, "AES-256-GCM", 32, 12, 16, AESGCM)
AEAD_CHACHA20_POLY1305 = Aead(0x0003, "ChaCha20Poly1305", 32, 12, 16, ChaCha20Poly1305)
AEAD_EXPORT_ONLY = Aead(0xFFFF, "Export-only", 0, 0, 0, None)


# --------------------------------------------------------------------------- #
# KEMs
# --------------------------------------------------------------------------- #
class Kem:
    id: int
    name: str
    Nsecret = 32
    Nenc: int
    Npk: int
    Nsk: int

    def generate(self) -> tuple[bytes, bytes]:
        """Return (private_key, public_key) as raw bytes."""
        sk = os.urandom(self.Nsk)
        return sk, self.public_key(sk)

    def public_key(self, sk: bytes) -> bytes:  # pragma: no cover - abstract
        raise NotImplementedError

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:  # -> (shared_secret, enc)
        raise NotImplementedError  # pragma: no cover

    def decap(self, enc: bytes, sk: bytes) -> bytes:
        raise NotImplementedError  # pragma: no cover

    def _check(self, what: str, data: bytes, n: int) -> bytes:
        if not isinstance(data, (bytes, bytearray, memoryview)) or len(data) != n:
            got = len(data) if isinstance(data, (bytes, bytearray, memoryview)) else type(data).__name__
            raise InvalidKeyError(f"{self.name} {what} must be {n} bytes, got {got}")
        return bytes(data)

    def __repr__(self) -> str:
        return f"<KEM {self.name} 0x{self.id:04x}>"


class _DHKemX25519(Kem):
    id, name, Nenc, Npk, Nsk = 0x0020, "DHKEM(X25519, HKDF-SHA256)", 32, 32, 32
    _kdf = KDF_HKDF_SHA256
    _suite_id = b"KEM" + _i2osp(0x0020, 2)

    def public_key(self, sk: bytes) -> bytes:
        sk = self._check("private key", sk, 32)
        return x25519.X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes_raw()

    def _extract_and_expand(self, dh: bytes, kem_context: bytes) -> bytes:
        prk = self._kdf.labeled_extract(self._suite_id, b"", b"eae_prk", dh)
        return self._kdf.labeled_expand(self._suite_id, prk, b"shared_secret", kem_context, self.Nsecret)

    def encap(self, pk: bytes, *, _ephemeral: bytes | None = None) -> tuple[bytes, bytes]:
        pk = self._check("public key", pk, 32)
        eph = (x25519.X25519PrivateKey.from_private_bytes(_ephemeral) if _ephemeral is not None
               else x25519.X25519PrivateKey.generate())
        try:
            dh = eph.exchange(x25519.X25519PublicKey.from_public_bytes(pk))
        except ValueError as exc:  # all-zero output (low-order point)
            raise InvalidKeyError(f"X25519 public key rejected: {exc}") from None
        enc = eph.public_key().public_bytes_raw()
        return self._extract_and_expand(dh, enc + pk), enc

    def decap(self, enc: bytes, sk: bytes) -> bytes:
        enc = self._check("encapsulation", enc, 32)
        sk = self._check("private key", sk, 32)
        k = x25519.X25519PrivateKey.from_private_bytes(sk)
        try:
            dh = k.exchange(x25519.X25519PublicKey.from_public_bytes(enc))
        except ValueError:
            raise DecryptionError("X25519 decapsulation failed") from None
        return self._extract_and_expand(dh, enc + k.public_key().public_bytes_raw())


class _MLKem(Kem):
    Nsk = 64  # FIPS 203 seed d || z

    def __init__(self, kem_id: int, name: str, priv_cls, pub_cls, npk: int, nenc: int):
        self.id, self.name, self._priv, self._pub, self.Npk, self.Nenc = kem_id, name, priv_cls, pub_cls, npk, nenc

    def public_key(self, sk: bytes) -> bytes:
        return self._priv.from_seed_bytes(self._check("private key", sk, 64)).public_key().public_bytes_raw()

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        try:
            return self._pub.from_public_bytes(self._check("public key", pk, self.Npk)).encapsulate()
        except ValueError as exc:
            raise InvalidKeyError(f"invalid {self.name} public key: {exc}") from None

    def decap(self, enc: bytes, sk: bytes) -> bytes:
        enc = self._check("encapsulation", enc, self.Nenc)
        try:  # implicit rejection: a modified enc gives a random-looking secret, caught by the AEAD
            return self._priv.from_seed_bytes(self._check("private key", sk, 64)).decapsulate(enc)
        except ValueError:
            raise DecryptionError(f"{self.name} decapsulation failed") from None


class _XWing(Kem):
    """X-Wing (draft-connolly-cfrg-xwing-kem) = HPKE MLKEM768-X25519 (draft-ietf-hpke-pq).

    ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel); pk = pk_M || pk_X; ct = ct_M || ct_X.
    """
    id, name, Nenc, Npk, Nsk = 0x647A, "MLKEM768-X25519 (X-Wing)", 1120, 1216, 32
    LABEL = b"\\.//^\\"  # 0x5c2e2f2f5e5c

    @staticmethod
    def expand(sk: bytes) -> tuple[mlkem.MLKEM768PrivateKey, x25519.X25519PrivateKey]:
        e = hashlib.shake_256(sk).digest(96)
        return mlkem.MLKEM768PrivateKey.from_seed_bytes(e[:64]), x25519.X25519PrivateKey.from_private_bytes(e[64:])

    def public_key(self, sk: bytes) -> bytes:
        m, x = self.expand(self._check("private key", sk, 32))
        return m.public_key().public_bytes_raw() + x.public_key().public_bytes_raw()

    def _combine(self, ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
        return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + self.LABEL).digest()

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        pk = self._check("public key", pk, 1216)
        pk_m, pk_x = pk[:1184], pk[1184:]
        try:
            ss_m, ct_m = mlkem.MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()
            eph = x25519.X25519PrivateKey.generate()
            ss_x = eph.exchange(x25519.X25519PublicKey.from_public_bytes(pk_x))
        except ValueError as exc:
            raise InvalidKeyError(f"invalid X-Wing public key: {exc}") from None
        ct_x = eph.public_key().public_bytes_raw()
        return self._combine(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x

    def decap(self, enc: bytes, sk: bytes) -> bytes:
        enc = self._check("encapsulation", enc, 1120)
        m, x = self.expand(self._check("private key", sk, 32))
        ct_m, ct_x = enc[:1088], enc[1088:]
        try:
            ss_m = m.decapsulate(ct_m)
            ss_x = x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
        except ValueError:
            raise DecryptionError("X-Wing decapsulation failed") from None
        return self._combine(ss_m, ss_x, ct_x, x.public_key().public_bytes_raw())


class _MLKem1024P384(Kem):
    """MLKEM1024-P384 (draft-ietf-hpke-pq, QSF combiner from draft-irtf-cfrg-hybrid-kems).

    ss = SHA3-256(ss_M || ss_T || ct_T || pk_T || "MLKEM1024-P384"); pk = pk_M || pk_T(uncompressed);
    ct = ct_M || ct_T. Private key here = ML-KEM seed (64) || P-384 scalar (48): pqchannel's component
    format (the draft also defines a 32-byte seed form; only the wire format matters for interop).
    """
    id, name, Nenc, Npk, Nsk = 0x0051, "MLKEM1024-P384", 1665, 1665, 112
    LABEL = b"MLKEM1024-P384"

    @staticmethod
    def _split(sk: bytes):
        from cryptography.hazmat.primitives.asymmetric import ec
        return (mlkem.MLKEM1024PrivateKey.from_seed_bytes(sk[:64]),
                ec.derive_private_key(int.from_bytes(sk[64:], "big"), ec.SECP384R1()))

    @staticmethod
    def _point(pub) -> bytes:
        from cryptography.hazmat.primitives import serialization as ser
        return pub.public_bytes(ser.Encoding.X962, ser.PublicFormat.UncompressedPoint)

    def generate(self) -> tuple[bytes, bytes]:
        from cryptography.hazmat.primitives.asymmetric import ec
        e = ec.generate_private_key(ec.SECP384R1())
        sk = os.urandom(64) + e.private_numbers().private_value.to_bytes(48, "big")
        return sk, self.public_key(sk)

    def public_key(self, sk: bytes) -> bytes:
        try:
            m, e = self._split(self._check("private key", sk, 112))
        except ValueError as exc:
            raise InvalidKeyError(f"invalid {self.name} private key: {exc}") from None
        return m.public_key().public_bytes_raw() + self._point(e.public_key())

    def _combine(self, ss_m, ss_t, ct_t, pk_t) -> bytes:
        return hashlib.sha3_256(ss_m + ss_t + ct_t + pk_t + self.LABEL).digest()

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        from cryptography.hazmat.primitives.asymmetric import ec
        pk = self._check("public key", pk, 1665)
        pk_m, pk_t = pk[:1568], pk[1568:]
        try:
            ss_m, ct_m = mlkem.MLKEM1024PublicKey.from_public_bytes(pk_m).encapsulate()
            eph = ec.generate_private_key(ec.SECP384R1())
            ss_t = eph.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), pk_t))
        except ValueError as exc:
            raise InvalidKeyError(f"invalid {self.name} public key: {exc}") from None
        ct_t = self._point(eph.public_key())
        return self._combine(ss_m, ss_t, ct_t, pk_t), ct_m + ct_t

    def decap(self, enc: bytes, sk: bytes) -> bytes:
        from cryptography.hazmat.primitives.asymmetric import ec
        enc = self._check("encapsulation", enc, 1665)
        m, e = self._split(self._check("private key", sk, 112))
        ct_m, ct_t = enc[:1568], enc[1568:]
        try:
            ss_m = m.decapsulate(ct_m)
            ss_t = e.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), ct_t))
        except ValueError:
            raise DecryptionError(f"{self.name} decapsulation failed") from None
        return self._combine(ss_m, ss_t, ct_t, self._point(e.public_key()))


KEM_X25519 = _DHKemX25519()
KEM_MLKEM768 = _MLKem(0x0041, "ML-KEM-768", mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, 1184, 1088)
KEM_MLKEM1024 = _MLKem(0x0042, "ML-KEM-1024", mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey, 1568, 1568)
KEM_XWING = _XWing()
KEM_MLKEM1024_P384 = _MLKem1024P384()

_KEMS = {k.id: k for k in (KEM_X25519, KEM_MLKEM768, KEM_MLKEM1024, KEM_XWING, KEM_MLKEM1024_P384)}
_KDFS = {k.id: k for k in (KDF_HKDF_SHA256, KDF_HKDF_SHA384, KDF_HKDF_SHA512)}
_AEADS = {a.id: a for a in (AEAD_AES_128_GCM, AEAD_AES_256_GCM, AEAD_CHACHA20_POLY1305, AEAD_EXPORT_ONLY)}


def kem_by_id(i: int) -> Kem:
    try:
        return _KEMS[i]
    except KeyError:
        raise InvalidKeyError(f"unsupported HPKE KEM id 0x{i:04x}") from None


def kdf_by_id(i: int) -> Kdf:
    try:
        return _KDFS[i]
    except KeyError:
        raise InvalidKeyError(f"unsupported HPKE KDF id 0x{i:04x}") from None


def aead_by_id(i: int) -> Aead:
    try:
        return _AEADS[i]
    except KeyError:
        raise InvalidKeyError(f"unsupported HPKE AEAD id 0x{i:04x}") from None


# --------------------------------------------------------------------------- #
# Context and suite
# --------------------------------------------------------------------------- #
class Context:
    """An HPKE encryption context (RFC 9180 section 5.2). Not thread-safe (sequence counter)."""

    def __init__(self, suite: "Suite", key: bytes, base_nonce: bytes, exporter_secret: bytes):
        self.suite, self._key, self._base_nonce, self._exporter_secret = suite, key, base_nonce, exporter_secret
        self._seq = 0

    def _nonce(self) -> bytes:
        nn = self.suite.aead.Nn
        if self._seq >= (1 << (8 * nn)) - 1:
            raise PQCError("HPKE message limit reached")
        return bytes(a ^ b for a, b in zip(self._base_nonce, _i2osp(self._seq, nn)))

    def seal(self, pt: bytes, aad: bytes = b"") -> bytes:
        ct = self.suite.aead.seal(self._key, self._nonce(), bytes(aad), bytes(pt))
        self._seq += 1
        return ct

    def open(self, ct: bytes, aad: bytes = b"") -> bytes:
        pt = self.suite.aead.open(self._key, self._nonce(), bytes(aad), bytes(ct))
        self._seq += 1
        return pt

    def export(self, exporter_context: bytes, length: int) -> bytes:
        return self.suite.kdf.labeled_expand(self.suite.suite_id, self._exporter_secret, b"sec",
                                             bytes(exporter_context), length)


@dataclass(frozen=True)
class Suite:
    kem: Kem
    kdf: Kdf
    aead: Aead

    @property
    def suite_id(self) -> bytes:
        return b"HPKE" + _i2osp(self.kem.id, 2) + _i2osp(self.kdf.id, 2) + _i2osp(self.aead.id, 2)

    @property
    def name(self) -> str:
        return f"{self.kem.name}/{self.kdf.name}/{self.aead.name}"

    def key_schedule(self, shared_secret: bytes, info: bytes, psk: bytes = b"", psk_id: bytes = b"") -> Context:
        """RFC 9180 section 5.1. mode_base without a PSK, mode_psk (5.1.2) with one."""
        psk, psk_id = bytes(psk), bytes(psk_id)
        if bool(psk) != bool(psk_id):
            raise InvalidKeyError("HPKE: psk and psk_id must be given together")
        if psk and len(psk) < 32:
            raise InvalidKeyError("HPKE: a PSK must have at least 32 bytes of entropy")
        mode = MODE_PSK if psk else MODE_BASE
        sid, kdf = self.suite_id, self.kdf
        psk_id_hash = kdf.labeled_extract(sid, b"", b"psk_id_hash", psk_id)
        info_hash = kdf.labeled_extract(sid, b"", b"info_hash", bytes(info))
        ctx = bytes([mode]) + psk_id_hash + info_hash
        secret = kdf.labeled_extract(sid, shared_secret, b"secret", psk)
        key = kdf.labeled_expand(sid, secret, b"key", ctx, self.aead.Nk) if self.aead.Nk else b""
        base_nonce = kdf.labeled_expand(sid, secret, b"base_nonce", ctx, self.aead.Nn) if self.aead.Nn else b""
        exporter_secret = kdf.labeled_expand(sid, secret, b"exp", ctx, kdf.Nh)
        return Context(self, key, base_nonce, exporter_secret)

    def setup_sender(self, pk: bytes, info: bytes = b"", psk: bytes = b"", psk_id: bytes = b"") -> tuple[bytes, Context]:
        ss, enc = self.kem.encap(pk)
        return enc, self.key_schedule(ss, info, psk, psk_id)

    def setup_recipient(self, enc: bytes, sk: bytes, info: bytes = b"", psk: bytes = b"",
                        psk_id: bytes = b"") -> Context:
        return self.key_schedule(self.kem.decap(enc, sk), info, psk, psk_id)

    # single-shot API, byte-compatible with pyca's hpke.Suite.encrypt/decrypt (enc || ct)
    def seal(self, pk: bytes, plaintext: bytes, info: bytes = b"", aad: bytes = b"") -> bytes:
        enc, ctx = self.setup_sender(pk, info)
        return enc + ctx.seal(plaintext, aad)

    def open(self, sk: bytes, sealed: bytes, info: bytes = b"", aad: bytes = b"") -> bytes:
        if len(sealed) < self.kem.Nenc + self.aead.Nt:
            raise DecryptionError("HPKE ciphertext too short")
        enc, ct = bytes(sealed[:self.kem.Nenc]), bytes(sealed[self.kem.Nenc:])
        return self.setup_recipient(enc, sk, info).open(ct, aad)


DEFAULT_SUITE = Suite(KEM_XWING, KDF_HKDF_SHA256, AEAD_AES_256_GCM)
