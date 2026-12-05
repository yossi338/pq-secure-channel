"""Introspection helpers: supported schemes and their exact sizes."""
from __future__ import annotations

from . import _schemes as S
from .config import resolve
from .errors import InvalidKeyError


def sizes() -> list[dict]:
    """Exact byte sizes for every supported scheme (raw algorithm bytes, plus the 5-byte header)."""
    rows = []
    for s in S.KEM_SCHEMES.values():
        rows.append({"type": "KEM", "scheme": s.name, "mode": s.mode, "public_key": s.public_key_len,
                     "private_key": s.private_key_len, "ciphertext_or_signature": s.ciphertext_len,
                     "shared_secret": 32, "header": S.HEADER_LEN})
    for s in S.SIG_SCHEMES.values():
        rows.append({"type": "Signature", "scheme": s.name, "mode": s.mode, "public_key": s.public_key_len,
                     "private_key": s.private_key_len, "ciphertext_or_signature": s.signature_len,
                     "shared_secret": None, "header": S.HEADER_LEN})
    return rows


def describe(blob: bytes) -> dict:
    """Identify any pqchannel key / ciphertext / signature / envelope without using it."""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < S.HEADER_LEN or blob[:2] != S.MAGIC:
        raise InvalidKeyError("not a pqchannel object")
    kind, sid = blob[3], blob[4]
    registry = S.SIG_SCHEMES if kind in (S.KIND_SIG_PUBLIC, S.KIND_SIG_PRIVATE, S.KIND_SIGNATURE) else S.KEM_SCHEMES
    scheme = registry.get(sid)
    if scheme is None:
        raise InvalidKeyError(f"unknown scheme id 0x{sid:02x}")
    return {"kind": S.KIND_NAMES.get(kind, "unknown"), "scheme": scheme.name, "mode": scheme.mode,
            "length": len(blob)}


def current_settings() -> dict:
    s = resolve()
    return {"mode": s.mode, "kem": s.kem, "sig": s.sig}
