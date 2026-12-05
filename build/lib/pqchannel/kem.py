"""
Key encapsulation (KEM): agree on a 32-byte shared secret with the holder of a public key.

    from pqchannel import kem

    keys = kem.generate_keypair()                    # mode/params from config (default: hybrid, ML-KEM-768)
    ciphertext, secret = kem.encapsulate(keys.public_key)
    assert kem.decapsulate(keys.private_key, ciphertext) == secret

Every scheme is a standard HPKE KEM (RFC 9180, draft-ietf-hpke-pq), so the bytes after the 5-byte
pqchannel header interoperate with Go crypto/hpke, Apple CryptoKit, pyca, libsodium, the Rust ohttp
crate and the pqchannel Java client:

  mode    ML-KEM-768                          ML-KEM-1024
  hybrid  X-Wing = X25519 + ML-KEM-768 (0x647A)   MLKEM1024-P384 (0x0051)
  pq      ML-KEM-768 (0x0041, FIPS 203)          ML-KEM-1024 (0x0042)
  off     DHKEM(X25519, HKDF-SHA256) (0x0020) - no post-quantum protection

Keys/ciphertexts are self-describing, so encapsulate/decapsulate need no mode. Objects made by
v0.2 (self-designed "X-Wing style" combiner) are still accepted, but never generated.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric import x25519

from . import _schemes as S
from .config import resolve
from .errors import DecryptionError, InvalidKeyError

SHARED_SECRET_LEN = 32
_LABEL = b"pqchannel hybrid kem v1\x00"
_LABEL_OFF = b"pqchannel x25519 kem v1\x00"


@dataclass(frozen=True)
class KeyPair:
    """A key pair. ``private_key`` is hidden from repr() so it never ends up in logs by accident."""
    public_key: bytes
    private_key: bytes = field(repr=False)
    scheme: str

    def __repr__(self) -> str:
        return f"KeyPair(scheme={self.scheme!r}, public_key=<{len(self.public_key)} bytes>, private_key=<redacted>)"


def generate_keypair(mode: str | None = None, param: str | None = None) -> KeyPair:
    """Generate a KEM key pair. ``mode``: off | hybrid | pq; ``param``: ML-KEM-768 | ML-KEM-1024."""
    cfg = resolve(mode=mode, kem=param)
    scheme = S.kem_scheme_for(cfg.mode, cfg.kem)
    priv, pub = scheme.hpke.generate()
    return KeyPair(S.header(S.KIND_KEM_PUBLIC, scheme.id) + pub,
                   S.header(S.KIND_KEM_PRIVATE, scheme.id) + priv, scheme.name)


def _legacy_generate(scheme: S.KemScheme) -> KeyPair:  # used only by tests of the v0.2 read path
    pub, priv = b"", b""
    if scheme.classical:
        xk = x25519.X25519PrivateKey.generate()
        pub += xk.public_key().public_bytes_raw()
        priv += xk.private_bytes_raw()
    if scheme.mlkem:
        mk = scheme.mlkem_private_cls().generate()
        pub += mk.public_key().public_bytes_raw()
        priv += mk.private_bytes_raw()  # 64-byte seed (d || z), FIPS 203 format
    return KeyPair(S.header(S.KIND_KEM_PUBLIC, scheme.id) + pub,
                   S.header(S.KIND_KEM_PRIVATE, scheme.id) + priv, scheme.name)


def _combine(scheme: S.KemScheme, ss_ml: bytes | None, ss_x: bytes | None, ct_x: bytes, pk_x: bytes) -> bytes:
    if scheme.mode == "pq":
        return ss_ml  # plain FIPS 203 shared secret
    if scheme.mode == "off":
        return hashlib.sha3_256(_LABEL_OFF + ss_x + ct_x + pk_x).digest()
    return hashlib.sha3_256(_LABEL + bytes([scheme.id]) + ss_ml + ss_x + ct_x + pk_x).digest()


def encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Return (ciphertext, shared_secret). Send the ciphertext to the key owner; keep the secret."""
    scheme, body = S.parse(public_key, S.KIND_KEM_PUBLIC, S.KEM_SCHEMES, lambda s: s.public_key_len)
    if scheme.hpke_id is not None:
        ss, enc = scheme.hpke.encap(body)
        return S.header(S.KIND_KEM_CIPHERTEXT, scheme.id) + enc, ss
    ct, ss_x, ss_ml, pk_x, ct_x = b"", None, None, b"", b""
    try:
        if scheme.classical:
            pk_x = body[:S.X25519_LEN]
            eph = x25519.X25519PrivateKey.generate()
            ss_x = eph.exchange(x25519.X25519PublicKey.from_public_bytes(pk_x))
            ct_x = eph.public_key().public_bytes_raw()
            ct += ct_x
            body = body[S.X25519_LEN:]
        if scheme.mlkem:
            ss_ml, ct_ml = scheme.mlkem_public_cls().from_public_bytes(body).encapsulate()
            ct += ct_ml
    except ValueError as exc:
        raise InvalidKeyError(f"invalid {scheme.name} public key: {exc}") from None
    return S.header(S.KIND_KEM_CIPHERTEXT, scheme.id) + ct, _combine(scheme, ss_ml, ss_x, ct_x, pk_x)


def decapsulate(private_key: bytes, ciphertext: bytes) -> bytes:
    """Recover the shared secret from a ciphertext produced by ``encapsulate``."""
    scheme, priv = S.parse(private_key, S.KIND_KEM_PRIVATE, S.KEM_SCHEMES, lambda s: s.private_key_len)
    ct_scheme, ct = S.parse(ciphertext, S.KIND_KEM_CIPHERTEXT, S.KEM_SCHEMES, lambda s: s.ciphertext_len)
    if ct_scheme.id != scheme.id:
        raise InvalidKeyError(f"ciphertext is for {ct_scheme.name} but the private key is {scheme.name}")
    if scheme.hpke_id is not None:
        return scheme.hpke.decap(ct, priv)
    ss_x, ss_ml, pk_x, ct_x = None, None, b"", b""
    try:
        if scheme.classical:
            xk = x25519.X25519PrivateKey.from_private_bytes(priv[:S.X25519_LEN])
            pk_x = xk.public_key().public_bytes_raw()
            ct_x = ct[:S.X25519_LEN]
            ss_x = xk.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
            priv, ct = priv[S.X25519_LEN:], ct[S.X25519_LEN:]
        if scheme.mlkem:
            # ML-KEM uses implicit rejection: a modified ciphertext yields a different (random-looking)
            # secret rather than an error, so callers must authenticate data with the secret (see envelope).
            ss_ml = scheme.mlkem_private_cls().from_seed_bytes(priv).decapsulate(ct)
    except ValueError as exc:
        raise DecryptionError(f"{scheme.name} decapsulation failed: {exc}") from None
    return _combine(scheme, ss_ml, ss_x, ct_x, pk_x)


def public_key_from_private(private_key: bytes) -> bytes:
    scheme, priv = S.parse(private_key, S.KIND_KEM_PRIVATE, S.KEM_SCHEMES, lambda s: s.private_key_len)
    if scheme.hpke_id is not None:
        return S.header(S.KIND_KEM_PUBLIC, scheme.id) + scheme.hpke.public_key(priv)
    pub = b""
    if scheme.classical:
        pub += x25519.X25519PrivateKey.from_private_bytes(priv[:32]).public_key().public_bytes_raw()
        priv = priv[32:]
    if scheme.mlkem:
        pub += scheme.mlkem_private_cls().from_seed_bytes(priv).public_key().public_bytes_raw()
    return S.header(S.KIND_KEM_PUBLIC, scheme.id) + pub
