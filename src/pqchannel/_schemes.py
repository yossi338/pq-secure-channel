"""
Scheme registry and self-describing binary encoding for keys, ciphertexts and signatures.

Every object produced by the developer API starts with a 5-byte header:

    b"PQ" | version (0x01) | kind | scheme_id

so the receiving side always knows which algorithm(s) to use and can reject a key of the
wrong kind or scheme with a clear error instead of producing garbage.
"""
from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from .errors import InvalidKeyError, SizeMismatchError

MAGIC = b"PQ"
VERSION = 1
HEADER_LEN = 5

KIND_KEM_PUBLIC = 0x01
KIND_KEM_PRIVATE = 0x02
KIND_KEM_CIPHERTEXT = 0x03
KIND_SIG_PUBLIC = 0x04
KIND_SIG_PRIVATE = 0x05
KIND_SIGNATURE = 0x06
KIND_ENVELOPE = 0x07          # v0.2 envelope (custom HKDF construction) - open only
KIND_ENVELOPE_HPKE = 0x08     # v0.3 envelope = HPKE (RFC 9180) single-shot

KIND_NAMES = {
    KIND_KEM_PUBLIC: "KEM public key", KIND_KEM_PRIVATE: "KEM private key",
    KIND_KEM_CIPHERTEXT: "KEM ciphertext", KIND_SIG_PUBLIC: "signature public key",
    KIND_SIG_PRIVATE: "signature private key", KIND_SIGNATURE: "signature", KIND_ENVELOPE: "envelope (v0.2)",
    KIND_ENVELOPE_HPKE: "envelope",
}

X25519_LEN = 32
ED25519_PK_LEN = 32
ED25519_SEED_LEN = 32
ED25519_SIG_LEN = 64


@dataclass(frozen=True)
class KemScheme:
    id: int
    name: str
    mode: str                # off | pq | hybrid
    classical: bool          # has a classical component
    mlkem: str | None        # ML-KEM parameter set or None
    ek_len: int = 0
    ct_len: int = 0
    seed_len: int = 0
    hpke_id: int | None = None   # standard HPKE KEM (v0.3+). None = legacy v0.2 custom combiner
    legacy: bool = False         # v0.2 scheme: still decrypts, never generated

    @property
    def hpke(self):
        from . import hpke
        return hpke.kem_by_id(self.hpke_id)

    @property
    def public_key_len(self) -> int:
        if self.hpke_id is not None:
            return self.hpke.Npk
        return (X25519_LEN if self.classical else 0) + self.ek_len

    @property
    def private_key_len(self) -> int:
        if self.hpke_id is not None:
            return self.hpke.Nsk
        return (X25519_LEN if self.classical else 0) + self.seed_len

    @property
    def ciphertext_len(self) -> int:
        if self.hpke_id is not None:
            return self.hpke.Nenc
        return (X25519_LEN if self.classical else 0) + self.ct_len

    def mlkem_private_cls(self):
        return {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey}[self.mlkem]

    def mlkem_public_cls(self):
        return {"ML-KEM-768": mlkem.MLKEM768PublicKey, "ML-KEM-1024": mlkem.MLKEM1024PublicKey}[self.mlkem]


@dataclass(frozen=True)
class SigScheme:
    id: int
    name: str
    mode: str
    classical: bool          # uses Ed25519
    mldsa: str | None
    pk_len: int = 0
    sig_len: int = 0
    seed_len: int = 0

    @property
    def public_key_len(self) -> int:
        return (ED25519_PK_LEN if self.classical else 0) + self.pk_len

    @property
    def private_key_len(self) -> int:
        return (ED25519_SEED_LEN if self.classical else 0) + self.seed_len

    @property
    def signature_len(self) -> int:
        return (ED25519_SIG_LEN if self.classical else 0) + self.sig_len

    def mldsa_private_cls(self):
        return {"ML-DSA-65": mldsa.MLDSA65PrivateKey, "ML-DSA-87": mldsa.MLDSA87PrivateKey}[self.mldsa]

    def mldsa_public_cls(self):
        return {"ML-DSA-65": mldsa.MLDSA65PublicKey, "ML-DSA-87": mldsa.MLDSA87PublicKey}[self.mldsa]


_K768 = dict(mlkem="ML-KEM-768", ek_len=1184, ct_len=1088, seed_len=64)
_K1024 = dict(mlkem="ML-KEM-1024", ek_len=1568, ct_len=1568, seed_len=64)
_D65 = dict(mldsa="ML-DSA-65", pk_len=1952, sig_len=3309, seed_len=32)
_D87 = dict(mldsa="ML-DSA-87", pk_len=2592, sig_len=4627, seed_len=32)

KEM_SCHEMES = {s.id: s for s in [
    # v0.3: every scheme is a standard HPKE KEM (RFC 9180 / draft-ietf-hpke-pq)
    KemScheme(0x04, "DHKEM-X25519", "off", True, None, hpke_id=0x0020),
    KemScheme(0x02, "ML-KEM-768", "pq", False, **_K768, hpke_id=0x0041),
    KemScheme(0x03, "ML-KEM-1024", "pq", False, **_K1024, hpke_id=0x0042),
    KemScheme(0x14, "X-Wing", "hybrid", True, **_K768, hpke_id=0x647A),            # X25519 + ML-KEM-768
    KemScheme(0x15, "MLKEM1024-P384", "hybrid", True, **_K1024, hpke_id=0x0051),   # P-384 + ML-KEM-1024
    # v0.2 legacy (self-designed combiner): decapsulate/open only, never generated
    KemScheme(0x01, "X25519 (v0.2 legacy)", "off", True, None, legacy=True),
    KemScheme(0x12, "X25519+ML-KEM-768 (v0.2 legacy)", "hybrid", True, **_K768, legacy=True),
    KemScheme(0x13, "X25519+ML-KEM-1024 (v0.2 legacy)", "hybrid", True, **_K1024, legacy=True),
]}

SIG_SCHEMES = {s.id: s for s in [
    SigScheme(0x21, "Ed25519", "off", True, None),
    SigScheme(0x22, "ML-DSA-65", "pq", False, **_D65),
    SigScheme(0x23, "ML-DSA-87", "pq", False, **_D87),
    SigScheme(0x32, "Ed25519+ML-DSA-65", "hybrid", True, **_D65),
    SigScheme(0x33, "Ed25519+ML-DSA-87", "hybrid", True, **_D87),
]}


def kem_scheme_for(mode: str, param: str) -> KemScheme:
    for s in KEM_SCHEMES.values():
        if not s.legacy and s.mode == mode and (mode == "off" or s.mlkem == param):
            return s
    raise InvalidKeyError(f"no KEM scheme for mode={mode} param={param}")


def sig_scheme_for(mode: str, param: str) -> SigScheme:
    for s in SIG_SCHEMES.values():
        if s.mode == mode and (mode == "off" or s.mldsa == param):
            return s
    raise InvalidKeyError(f"no signature scheme for mode={mode} param={param}")


def header(kind: int, scheme_id: int) -> bytes:
    return MAGIC + bytes([VERSION, kind, scheme_id])


def parse(data, expected_kind: int, registry: dict, length_of=None):
    """Validate header + total length. Returns (scheme, body)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise InvalidKeyError(f"expected bytes for {KIND_NAMES[expected_kind]}, got {type(data).__name__}")
    data = bytes(data)
    if len(data) < HEADER_LEN or data[:2] != MAGIC:
        raise InvalidKeyError(f"not a pqchannel {KIND_NAMES[expected_kind]} (bad header)")
    if data[2] != VERSION:
        raise InvalidKeyError(f"unsupported encoding version {data[2]}")
    kind, scheme_id = data[3], data[4]
    if kind != expected_kind:
        raise InvalidKeyError(
            f"expected a {KIND_NAMES[expected_kind]}, got a {KIND_NAMES.get(kind, f'unknown object (kind {kind})')}")
    scheme = registry.get(scheme_id)
    if scheme is None:
        raise InvalidKeyError(f"unknown scheme id 0x{scheme_id:02x}")
    body = data[HEADER_LEN:]
    if length_of is not None:
        expected = length_of(scheme)
        if len(body) != expected:
            raise SizeMismatchError(
                f"{scheme.name} {KIND_NAMES[expected_kind]} must be {expected} bytes (+{HEADER_LEN} header), "
                f"got {len(body)}")
    return scheme, body
