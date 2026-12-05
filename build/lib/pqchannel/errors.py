"""
Exception hierarchy. Every error raised by pqchannel derives from PQCError.
Messages never contain key material, plaintext or secrets.
"""


class PQCError(Exception):
    """Base class for all pqchannel errors."""


class ConfigurationError(PQCError):
    """Invalid mode / parameter set / configuration file / environment variable."""


class InvalidKeyError(PQCError):
    """A key is malformed, of the wrong type, or belongs to a different scheme."""


class SizeMismatchError(InvalidKeyError):
    """A key, ciphertext or signature has the wrong length for its scheme."""


class InvalidSignatureError(PQCError):
    """A signature did not verify (for hybrid schemes: at least one part failed)."""


class DecryptionError(PQCError):
    """Authenticated decryption failed: data was modified, forged, or the wrong key was used."""


# Secure-channel specific errors
class HandshakeError(PQCError):
    """Channel handshake failed: wrong server identity (possible MITM), bad signature or malformed message."""


class IntegrityError(DecryptionError):
    """A channel record failed authentication (tampering or forgery)."""


class ReplayError(PQCError):
    """A channel record was replayed or received out of order."""


class SessionExpiredError(PQCError):
    """The server no longer knows the session. Non-idempotent requests are NOT retried automatically,
    because the original request may or may not have been executed."""


__all__ = [
    "PQCError", "ConfigurationError", "InvalidKeyError", "SizeMismatchError", "InvalidSignatureError",
    "DecryptionError", "HandshakeError", "IntegrityError", "ReplayError", "SessionExpiredError",
]
