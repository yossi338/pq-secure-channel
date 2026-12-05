"""
Envelope encryption: encrypt data (a file, a message, a data key) to a KEM public key.

    from pqchannel import kem, envelope

    keys = kem.generate_keypair()
    sealed = envelope.seal(keys.public_key, b"secret data", aad=b"record-1001")
    plain = envelope.open(keys.private_key, sealed, aad=b"record-1001")

Construction (v0.3): standard HPKE (RFC 9180) single-shot, base mode.

    suite  = HPKE(KEM of the key's scheme, HKDF-SHA256, AES-256-GCM)
    output = header(5) || enc || HPKE.Seal(pk, info="pqchannel envelope v2" || header, aad, plaintext)

So ``output[5:]`` is exactly what any HPKE library produces/accepts with that info string, e.g. pyca
``hpke.Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM).decrypt(output[5:], key, info)``.

Any modification of any byte, or a wrong ``aad``, raises DecryptionError. Envelopes made by v0.2
(custom HKDF construction, kind 0x07) can still be opened.
"""
from __future__ import annotations

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import _schemes as S
from . import hpke, kem
from .errors import DecryptionError, InvalidKeyError

INFO = b"pqchannel envelope v2\x00"
TAG_LEN = 16
_LEGACY_INFO = b"pqchannel envelope v1\x00"
_LEGACY_NONCE_LEN = 12


def suite_for(scheme: S.KemScheme) -> hpke.Suite:
    return hpke.Suite(scheme.hpke, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES_256_GCM)


def overhead(scheme_name: str) -> int:
    """Bytes added on top of the plaintext for a given KEM scheme name."""
    for s in S.KEM_SCHEMES.values():
        if s.name == scheme_name:
            if s.legacy:
                return S.HEADER_LEN + s.ciphertext_len + _LEGACY_NONCE_LEN + TAG_LEN
            return S.HEADER_LEN + s.ciphertext_len + TAG_LEN
    raise InvalidKeyError(f"unknown KEM scheme {scheme_name!r}")


def seal(public_key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    if not isinstance(plaintext, (bytes, bytearray, memoryview)):
        raise InvalidKeyError("plaintext must be bytes")
    scheme, pk = S.parse(public_key, S.KIND_KEM_PUBLIC, S.KEM_SCHEMES, lambda s: s.public_key_len)
    if scheme.legacy:
        raise InvalidKeyError(f"{scheme.name} keys are read-only in v0.3; generate a new key pair")
    hdr = S.header(S.KIND_ENVELOPE_HPKE, scheme.id)
    return hdr + suite_for(scheme).seal(pk, bytes(plaintext), info=INFO + hdr, aad=bytes(aad))


def open(private_key: bytes, sealed: bytes, aad: bytes = b"") -> bytes:  # noqa: A001 - mirrors seal/open
    if isinstance(sealed, (bytes, bytearray)) and len(sealed) >= S.HEADER_LEN and sealed[3] == S.KIND_ENVELOPE:
        return _legacy_open(private_key, bytes(sealed), aad)
    scheme, rest = S.parse(sealed, S.KIND_ENVELOPE_HPKE, S.KEM_SCHEMES)
    if scheme.legacy:
        raise InvalidKeyError("malformed envelope")
    min_len = scheme.ciphertext_len + TAG_LEN
    if len(rest) < min_len:
        raise S.SizeMismatchError(f"{scheme.name} envelope must be at least {min_len + S.HEADER_LEN} bytes")
    key_scheme, sk = S.parse(private_key, S.KIND_KEM_PRIVATE, S.KEM_SCHEMES, lambda s: s.private_key_len)
    if key_scheme.id != scheme.id:
        raise InvalidKeyError(f"envelope is for {scheme.name} but the private key is {key_scheme.name}")
    hdr = bytes(sealed[:S.HEADER_LEN])
    return suite_for(scheme).open(sk, rest, info=INFO + hdr, aad=bytes(aad))


def _legacy_open(private_key: bytes, sealed: bytes, aad: bytes) -> bytes:
    """v0.2 envelopes: HKDF-SHA384 over the custom KEM secret, AES-256-GCM."""
    scheme, rest = S.parse(sealed, S.KIND_ENVELOPE, S.KEM_SCHEMES)
    min_len = scheme.ciphertext_len + _LEGACY_NONCE_LEN + TAG_LEN
    if len(rest) < min_len:
        raise S.SizeMismatchError(f"{scheme.name} envelope must be at least {min_len + S.HEADER_LEN} bytes")
    hdr = sealed[:S.HEADER_LEN]
    ct_kem = rest[:scheme.ciphertext_len]
    nonce = rest[scheme.ciphertext_len:scheme.ciphertext_len + _LEGACY_NONCE_LEN]
    body = rest[scheme.ciphertext_len + _LEGACY_NONCE_LEN:]
    ss = kem.decapsulate(private_key, S.header(S.KIND_KEM_CIPHERTEXT, scheme.id) + ct_kem)
    key = HKDF(algorithm=hashes.SHA384(), length=32, salt=None, info=_LEGACY_INFO + hdr + ct_kem).derive(ss)
    try:
        return AESGCM(key).decrypt(nonce, body, hdr + ct_kem + bytes(aad))
    except InvalidTag:
        raise DecryptionError("envelope authentication failed (modified data, wrong key or wrong aad)") from None
