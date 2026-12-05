"""
Digital signatures.

    from pqchannel import sign

    keys = sign.generate_keypair()                 # default: hybrid Ed25519 + ML-DSA-65
    sig = sign.sign(keys.private_key, b"message")
    sign.verify(keys.public_key, b"message", sig)  # raises InvalidSignatureError if invalid
    sign.is_valid(keys.public_key, b"message", sig)  # -> bool

Modes:
* "pq"     - pure ML-DSA (FIPS 204) over the message with the given context string.
             Interoperable with any FIPS 204 implementation.
* "hybrid" - Ed25519 AND ML-DSA must both verify. Both sign a domain-separated message
             (label || scheme || context || message), so a hybrid signature cannot be split
             into a valid single-algorithm signature (no stripping).
* "off"    - Ed25519 only (same domain separation as hybrid).
"""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from . import _schemes as S
from .config import resolve
from .errors import InvalidKeyError, InvalidSignatureError
from .kem import KeyPair

_LABEL = b"pqchannel composite signature v1\x00"
MAX_CONTEXT_LEN = 255


def _check_context(context: bytes) -> bytes:
    if not isinstance(context, (bytes, bytearray)):
        raise InvalidKeyError("context must be bytes")
    if len(context) > MAX_CONTEXT_LEN:
        raise InvalidKeyError(f"context must be at most {MAX_CONTEXT_LEN} bytes")
    return bytes(context)


def _composite_message(scheme: S.SigScheme, context: bytes, message: bytes) -> bytes:
    return _LABEL + bytes([scheme.id, len(context)]) + context + message


def generate_keypair(mode: str | None = None, param: str | None = None) -> KeyPair:
    """Generate a signing key pair. ``mode``: off | hybrid | pq; ``param``: ML-DSA-65 | ML-DSA-87."""
    cfg = resolve(mode=mode, sig=param)
    scheme = S.sig_scheme_for(cfg.mode, cfg.sig)
    pub, priv = b"", b""
    if scheme.classical:
        ek = ed25519.Ed25519PrivateKey.generate()
        pub += ek.public_key().public_bytes_raw()
        priv += ek.private_bytes_raw()
    if scheme.mldsa:
        mk = scheme.mldsa_private_cls().generate()
        pub += mk.public_key().public_bytes_raw()
        priv += mk.private_bytes_raw()  # 32-byte seed (FIPS 204 xi)
    return KeyPair(S.header(S.KIND_SIG_PUBLIC, scheme.id) + pub,
                   S.header(S.KIND_SIG_PRIVATE, scheme.id) + priv, scheme.name)


def sign(private_key: bytes, message: bytes, context: bytes = b"") -> bytes:
    """Sign ``message``. ``context`` is an optional application label (max 255 bytes)."""
    scheme, priv = S.parse(private_key, S.KIND_SIG_PRIVATE, S.SIG_SCHEMES, lambda s: s.private_key_len)
    context = _check_context(context)
    if not isinstance(message, (bytes, bytearray, memoryview)):
        raise InvalidKeyError("message must be bytes")
    message = bytes(message)
    out = b""
    try:
        if scheme.mode == "pq":
            out = scheme.mldsa_private_cls().from_seed_bytes(priv).sign(message, context or None)
        else:
            m = _composite_message(scheme, context, message)
            out = ed25519.Ed25519PrivateKey.from_private_bytes(priv[:32]).sign(m)
            if scheme.mldsa:
                out += scheme.mldsa_private_cls().from_seed_bytes(priv[32:]).sign(m)
    except ValueError as exc:
        raise InvalidKeyError(f"invalid {scheme.name} private key: {exc}") from None
    return S.header(S.KIND_SIGNATURE, scheme.id) + out


def verify(public_key: bytes, message: bytes, signature: bytes, context: bytes = b"") -> None:
    """Return None if valid; raise InvalidSignatureError otherwise (or InvalidKeyError for bad inputs)."""
    scheme, pub = S.parse(public_key, S.KIND_SIG_PUBLIC, S.SIG_SCHEMES, lambda s: s.public_key_len)
    sig_scheme, sig = S.parse(signature, S.KIND_SIGNATURE, S.SIG_SCHEMES, lambda s: s.signature_len)
    if sig_scheme.id != scheme.id:
        raise InvalidSignatureError(f"signature is {sig_scheme.name} but the public key is {scheme.name}")
    context = _check_context(context)
    message = bytes(message)
    try:
        if scheme.mode == "pq":
            scheme.mldsa_public_cls().from_public_bytes(pub).verify(sig, message, context or None)
        else:
            m = _composite_message(scheme, context, message)
            ed25519.Ed25519PublicKey.from_public_bytes(pub[:32]).verify(sig[:64], m)
            if scheme.mldsa:
                scheme.mldsa_public_cls().from_public_bytes(pub[32:]).verify(sig[64:], m)
    except InvalidSignature:
        raise InvalidSignatureError(f"{scheme.name} signature verification failed") from None
    except ValueError as exc:
        raise InvalidKeyError(f"invalid {scheme.name} public key: {exc}") from None


def is_valid(public_key: bytes, message: bytes, signature: bytes, context: bytes = b"") -> bool:
    """Boolean convenience wrapper around verify(). Malformed keys still raise."""
    try:
        verify(public_key, message, signature, context)
        return True
    except InvalidSignatureError:
        return False


def public_key_from_private(private_key: bytes) -> bytes:
    scheme, priv = S.parse(private_key, S.KIND_SIG_PRIVATE, S.SIG_SCHEMES, lambda s: s.private_key_len)
    pub = b""
    if scheme.classical:
        pub += ed25519.Ed25519PrivateKey.from_private_bytes(priv[:32]).public_key().public_bytes_raw()
        priv = priv[32:]
    if scheme.mldsa:
        pub += scheme.mldsa_private_cls().from_seed_bytes(priv).public_key().public_bytes_raw()
    return S.header(S.KIND_SIG_PUBLIC, scheme.id) + pub
