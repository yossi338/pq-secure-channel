"""
Cryptographic primitives for the PQC-1 secure channel.

Everything here is built on the `cryptography` package (OpenSSL backend), which
ships NIST-standardised post-quantum algorithms:

* ML-KEM-768  (FIPS 203)  - key encapsulation
* ML-DSA-65   (FIPS 204)  - digital signatures

Every primitive is used in *hybrid* mode together with a classical algorithm
(X25519 / Ed25519). An attacker has to break BOTH the classical and the
post-quantum algorithm to break the channel.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_VERSION = "PQC-1"
CIPHER_SUITE = "X25519MLKEM768_Ed25519MLDSA65_AES256GCM_SHA384"

SIGNATURE_CONTEXT = b"PQC-1 server handshake signature\x00"
FINGERPRINT_CONTEXT = b"PQC-1 identity\x00"
KDF_INFO = b"PQC-1 traffic keys v1"

ED25519_SIG_LEN = 64


from .errors import HandshakeError, IntegrityError, PQCError, ReplayError  # noqa: E402,F401


# --------------------------------------------------------------------------- #
# Encoding helpers
# --------------------------------------------------------------------------- #
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    try:
        return base64.b64decode(data, validate=True)
    except Exception as exc:  # binascii.Error, TypeError
        raise PQCError(f"invalid base64 field: {exc}") from exc


def canonical_json(obj: dict) -> bytes:
    """Deterministic JSON encoding used for transcript hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def transcript_hash(*messages: dict) -> bytes:
    h = hashlib.sha384()
    for msg in messages:
        encoded = canonical_json(msg)
        h.update(len(encoded).to_bytes(4, "big"))
        h.update(encoded)
    return h.digest()


# --------------------------------------------------------------------------- #
# Long-term server identity: hybrid Ed25519 + ML-DSA-65 signatures
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class IdentityPublicKey:
    ed25519: bytes  # 32 bytes
    mldsa65: bytes  # 1952 bytes

    def fingerprint(self) -> str:
        """SHA-256 over both public keys. This is what clients pin."""
        return hashlib.sha256(FINGERPRINT_CONTEXT + self.ed25519 + self.mldsa65).hexdigest()

    def verify(self, signature: bytes, message: bytes) -> None:
        """Both signatures must be valid. Raises HandshakeError otherwise."""
        if len(signature) <= ED25519_SIG_LEN:
            raise HandshakeError("signature too short")
        ed_sig, ml_sig = signature[:ED25519_SIG_LEN], signature[ED25519_SIG_LEN:]
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(self.ed25519).verify(ed_sig, message)
            mldsa.MLDSA65PublicKey.from_public_bytes(self.mldsa65).verify(ml_sig, message)
        except (InvalidSignature, ValueError) as exc:
            raise HandshakeError("server signature verification FAILED") from exc

    def to_dict(self) -> dict:
        return {
            "alg": "Ed25519+ML-DSA-65",
            "ed25519": b64e(self.ed25519),
            "mldsa65": b64e(self.mldsa65),
            "fingerprint": self.fingerprint(),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "IdentityPublicKey":
        try:
            pub = cls(ed25519=b64d(d["ed25519"]), mldsa65=b64d(d["mldsa65"]))
            # Validate the encodings early.
            ed25519.Ed25519PublicKey.from_public_bytes(pub.ed25519)
            mldsa.MLDSA65PublicKey.from_public_bytes(pub.mldsa65)
        except (KeyError, TypeError, ValueError) as exc:
            raise HandshakeError(f"malformed identity public key: {exc}") from exc
        return pub


class IdentityKey:
    """A server's long-term signing identity (keep the private part secret!)."""

    def __init__(self, ed_priv: ed25519.Ed25519PrivateKey, ml_priv: mldsa.MLDSA65PrivateKey):
        self._ed = ed_priv
        self._ml = ml_priv

    @classmethod
    def generate(cls) -> "IdentityKey":
        return cls(ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate())

    def public(self) -> IdentityPublicKey:
        return IdentityPublicKey(
            ed25519=self._ed.public_key().public_bytes_raw(),
            mldsa65=self._ml.public_key().public_bytes_raw(),
        )

    def sign(self, message: bytes) -> bytes:
        return self._ed.sign(message) + self._ml.sign(message)

    # Serialisation (private seeds). Store with strict file permissions / in a KMS.
    def to_dict(self) -> dict:
        return {
            "type": "pqchannel-identity-private",
            "alg": "Ed25519+ML-DSA-65",
            "ed25519_seed": b64e(self._ed.private_bytes_raw()),
            "mldsa65_seed": b64e(self._ml.private_bytes_raw()),
            "public": self.public().to_dict(),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "IdentityKey":
        return cls(
            ed25519.Ed25519PrivateKey.from_private_bytes(b64d(d["ed25519_seed"])),
            mldsa.MLDSA65PrivateKey.from_seed_bytes(b64d(d["mldsa65_seed"])),
        )


# --------------------------------------------------------------------------- #
# Ephemeral hybrid key exchange: X25519 + ML-KEM-768
# --------------------------------------------------------------------------- #
class ClientKeyShare:
    """Ephemeral client keys - fresh for every session (forward secrecy)."""

    def __init__(self) -> None:
        self._x = x25519.X25519PrivateKey.generate()
        self._kem = mlkem.MLKEM768PrivateKey.generate()

    @property
    def x25519_public(self) -> bytes:
        return self._x.public_key().public_bytes_raw()

    @property
    def mlkem_encapsulation_key(self) -> bytes:
        return self._kem.public_key().public_bytes_raw()

    def finish(self, server_x25519: bytes, mlkem_ciphertext: bytes) -> tuple[bytes, bytes]:
        """Return (ss_mlkem, ss_x25519)."""
        try:
            ss_x = self._x.exchange(x25519.X25519PublicKey.from_public_bytes(server_x25519))
            ss_ml = self._kem.decapsulate(mlkem_ciphertext)
        except ValueError as exc:
            raise HandshakeError(f"key exchange failed: {exc}") from exc
        return ss_ml, ss_x


def server_key_share(client_x25519: bytes, client_mlkem_ek: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Server side. Returns (server_x25519_pub, mlkem_ciphertext, ss_mlkem, ss_x25519)."""
    try:
        peer_x = x25519.X25519PublicKey.from_public_bytes(client_x25519)
        peer_kem = mlkem.MLKEM768PublicKey.from_public_bytes(client_mlkem_ek)
    except ValueError as exc:
        raise HandshakeError(f"invalid client key share: {exc}") from exc
    eph = x25519.X25519PrivateKey.generate()
    ss_x = eph.exchange(peer_x)
    ss_ml, ct = peer_kem.encapsulate()
    return eph.public_key().public_bytes_raw(), ct, ss_ml, ss_x


# --------------------------------------------------------------------------- #
# Key schedule
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class TrafficKeys:
    client_to_server: bytes
    server_to_client: bytes


def derive_traffic_keys(ss_mlkem: bytes, ss_x25519: bytes, th: bytes) -> TrafficKeys:
    """HKDF-SHA384 over the concatenated hybrid secrets, salted by the transcript."""
    okm = HKDF(algorithm=hashes.SHA384(), length=64, salt=th, info=KDF_INFO).derive(ss_mlkem + ss_x25519)
    return TrafficKeys(client_to_server=okm[:32], server_to_client=okm[32:])


# --------------------------------------------------------------------------- #
# Record protection: AES-256-GCM with sequence-number nonces
# --------------------------------------------------------------------------- #
_DIRECTION_PREFIX = {"c2s": b"\x00\x00\x00\x01", "s2c": b"\x00\x00\x00\x02"}


class RecordCipher:
    def __init__(self, key: bytes, session_id: str, direction: str):
        if direction not in _DIRECTION_PREFIX:
            raise ValueError("direction must be 'c2s' or 's2c'")
        self._aead = AESGCM(key)
        self._session_id = session_id
        self._direction = direction

    def _nonce(self, seq: int) -> bytes:
        return _DIRECTION_PREFIX[self._direction] + seq.to_bytes(8, "big")

    def _aad(self, seq: int) -> bytes:
        return f"{PROTOCOL_VERSION}|{self._session_id}|{self._direction}|{seq}".encode()

    def seal(self, seq: int, plaintext: bytes) -> bytes:
        return self._aead.encrypt(self._nonce(seq), plaintext, self._aad(seq))

    def open(self, seq: int, ciphertext: bytes) -> bytes:
        try:
            return self._aead.decrypt(self._nonce(seq), ciphertext, self._aad(seq))
        except InvalidTag as exc:
            raise IntegrityError("record authentication FAILED - data was tampered with or forged") from exc


def random_bytes(n: int) -> bytes:
    return os.urandom(n)
