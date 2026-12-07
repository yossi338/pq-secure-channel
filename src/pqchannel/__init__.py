"""
pqchannel - post-quantum cryptography for developers (PyPI distribution: ``pq-secure-channel``).

The core (kem, sign, envelope, hpke, ohttp, bhttp) depends only on ``cryptography`` and works over
any transport: HTTP, WebSocket, MQTT, gRPC, message queues, files, Bluetooth. The HTTP client and the
gateway need the optional extras: ``pip install "pq-secure-channel[client]"`` or ``[gateway]``.

Two layers:

* Developer API (standard NIST algorithms, safe defaults, config-switchable modes):
      from pqchannel import kem, sign, envelope, hpke
* Compact sessions for IoT and messaging (one PQ key exchange, then 34 bytes per message):
      from pqchannel import session
* PQC-2 secure channel = Oblivious HTTP (RFC 9458) + X-Wing HPKE, signed/pinned gateway keys:
      from pqchannel import OHTTPClient         # client SDK (Java client: clients/java)
      pqchannel ohttp-serve ...                 # PQ gateway (CLI)
* PQC-1 (v0.2 custom handshake protocol) is kept for comparison: PQClient / pqchannel serve.
"""
from . import bhttp, envelope, hpke, info, kem, ohttp, session, sign, signers
from .config import Settings, resolve
from .crypto import CIPHER_SUITE, PROTOCOL_VERSION, IdentityKey, IdentityPublicKey
from .errors import (
    ConfigurationError,
    DecryptionError,
    HandshakeError,
    IntegrityError,
    InvalidKeyError,
    InvalidSignatureError,
    PQCError,
    ReplayError,
    SessionExpiredError,
    SizeMismatchError,
)
from .kem import KeyPair
from .keys import load_identity, load_public_identity, save_identity

__version__ = "0.6.0"

# HTTP-specific classes are loaded on first use, so the core works without httpx / fastapi installed.
_LAZY = {
    "PQClient": ".client", "PQResponse": ".client",
    "OHTTPClient": ".ohttp_client", "DuplicateRequestError": ".ohttp_client",
    "ReceiptUnavailableError": ".ohttp_client",
}


def __getattr__(name):
    mod = _LAZY.get(name)
    if mod is None:
        raise AttributeError(f"module 'pqchannel' has no attribute {name!r}")
    import importlib
    try:
        value = getattr(importlib.import_module(mod, __name__), name)
    except ModuleNotFoundError as e:  # pragma: no cover - depends on installed extras
        raise ImportError(
            f"pqchannel.{name} needs the HTTP client extra: pip install \"pq-secure-channel[client]\""
        ) from e
    globals()[name] = value
    return value

__all__ = [
    "kem", "sign", "envelope", "session", "info", "hpke", "ohttp", "bhttp", "signers", "KeyPair", "Settings", "resolve",
    "OHTTPClient", "DuplicateRequestError", "ReceiptUnavailableError",
    "PQClient", "PQResponse", "IdentityKey", "IdentityPublicKey",
    "PQCError", "ConfigurationError", "InvalidKeyError", "SizeMismatchError", "InvalidSignatureError",
    "DecryptionError", "HandshakeError", "IntegrityError", "ReplayError", "SessionExpiredError",
    "PROTOCOL_VERSION", "CIPHER_SUITE", "load_identity", "load_public_identity", "save_identity",
]
