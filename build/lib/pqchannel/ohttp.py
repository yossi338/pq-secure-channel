"""
Oblivious HTTP (RFC 9458) message encapsulation with post-quantum HPKE, plus the PQC-2 signed
key bundle that replaces "pin a fingerprint, then do a custom handshake".

Wire formats (all standard except the bundle wrapper):

* key config           RFC 9458 section 3   key_id(8) kem_id(16) pk kdf/aead list
* application/ohttp-keys                     list of 2-byte length-prefixed key configs
* message/ohttp-req    RFC 9458 section 4.3 hdr(7) || enc || HPKE ciphertext of a BHTTP request
* message/ohttp-res    RFC 9458 section 4.4 response_nonce || AEAD ciphertext of a BHTTP response
* PQC-2 key bundle     "PQKB" | ver | issued | expires | ohttp-keys | signer pk | signature
                       The signature is a pqchannel hybrid Ed25519+ML-DSA-65 signature; clients pin
                       the signer's fingerprint. This gives the explicit, pinned PQ server identity
                       that OHTTP alone does not have.
"""
from __future__ import annotations

import base64
import json
import os
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import hpke, sign
from .errors import ConfigurationError, DecryptionError, InvalidKeyError, InvalidSignatureError, PQCError
from .signers import Signer, fingerprint

REQUEST_LABEL = b"message/bhttp request"
RESPONSE_LABEL = b"message/bhttp response"
MEDIA_REQUEST = "message/ohttp-req"
MEDIA_RESPONSE = "message/ohttp-res"
MEDIA_KEYS = "application/ohttp-keys"
MEDIA_BUNDLE = "application/pqchannel-ohttp-keys"

BUNDLE_MAGIC = b"PQKB"
BUNDLE_VERSION = 1
BUNDLE_CONTEXT = b"pqchannel ohttp keys v1"

# AES-256-GCM preferred; ChaCha20-Poly1305 (also a 256-bit key) for peers without AES-256 (e.g. the Rust
# reference implementation's X-Wing backend).
DEFAULT_SUITES = ((hpke.KDF_HKDF_SHA256.id, hpke.AEAD_AES_256_GCM.id),
                  (hpke.KDF_HKDF_SHA256.id, hpke.AEAD_CHACHA20_POLY1305.id))


class UnknownKeyError(DecryptionError):
    """The request names a key id / suite this gateway does not (or no longer) have."""


# --------------------------------------------------------------------------- #
# Key configs
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class KeyConfig:
    key_id: int
    kem_id: int
    public_key: bytes
    suites: tuple = DEFAULT_SUITES  # ((kdf_id, aead_id), ...)

    def encode(self) -> bytes:
        algs = b"".join(struct.pack(">HH", k, a) for k, a in self.suites)
        return struct.pack(">BH", self.key_id, self.kem_id) + self.public_key + struct.pack(">H", len(algs)) + algs

    @classmethod
    def decode(cls, data: bytes) -> "KeyConfig":
        data = bytes(data)
        if len(data) < 3:
            raise InvalidKeyError("key config too short")
        key_id, kem_id = struct.unpack(">BH", data[:3])
        npk = hpke.kem_by_id(kem_id).Npk
        if len(data) < 3 + npk + 2:
            raise InvalidKeyError("key config truncated")
        pk = data[3:3 + npk]
        (alen,) = struct.unpack(">H", data[3 + npk:5 + npk])
        algs = data[5 + npk:]
        if alen != len(algs) or alen == 0 or alen % 4:
            raise InvalidKeyError("bad key config cipher suite list")
        suites = tuple(struct.unpack(">HH", algs[i:i + 4]) for i in range(0, alen, 4))
        return cls(key_id, kem_id, pk, suites)

    @property
    def kem(self) -> hpke.Kem:
        return hpke.kem_by_id(self.kem_id)


def encode_key_list(configs) -> bytes:
    """application/ohttp-keys (RFC 9458 section 3.2)."""
    return b"".join(struct.pack(">H", len(e)) + e for e in (c.encode() for c in configs))


def decode_key_list(data: bytes) -> list[KeyConfig]:
    data, out, i = bytes(data), [], 0
    while i < len(data):
        if i + 2 > len(data):
            raise InvalidKeyError("truncated key list")
        (n,) = struct.unpack(">H", data[i:i + 2])
        if i + 2 + n > len(data):
            raise InvalidKeyError("truncated key list")
        try:
            cfg = KeyConfig.decode(data[i + 2:i + 2 + n])
            _preferred_suite(cfg)
            out.append(cfg)
        except InvalidKeyError:
            pass  # RFC 9458: skip configs with unsupported algorithms
        i += 2 + n
    return out


def _suite(cfg: KeyConfig, kdf_id: int, aead_id: int) -> hpke.Suite:
    return hpke.Suite(cfg.kem, hpke.kdf_by_id(kdf_id), hpke.aead_by_id(aead_id))


def _header(cfg: KeyConfig, kdf_id: int, aead_id: int) -> bytes:
    return struct.pack(">BHHH", cfg.key_id, cfg.kem_id, kdf_id, aead_id)


# --------------------------------------------------------------------------- #
# Client side
# --------------------------------------------------------------------------- #
class ClientResponseContext:
    def __init__(self, suite: hpke.Suite, ctx: hpke.Context, enc: bytes):
        self._suite, self._ctx, self.enc = suite, ctx, enc

    def decapsulate(self, enc_response: bytes) -> bytes:
        aead, kdf = self._suite.aead, self._suite.kdf
        n = max(aead.Nn, aead.Nk)
        enc_response = bytes(enc_response)
        if len(enc_response) < n + aead.Nt:
            raise DecryptionError("encapsulated response too short")
        nonce, ct = enc_response[:n], enc_response[n:]
        key, iv = _response_keys(self._ctx, self._suite, self.enc, nonce)
        return aead.open(key, iv, b"", ct)


def _response_keys(ctx: hpke.Context, suite: hpke.Suite, enc: bytes, response_nonce: bytes) -> tuple[bytes, bytes]:
    aead, kdf = suite.aead, suite.kdf
    secret = ctx.export(RESPONSE_LABEL, max(aead.Nn, aead.Nk))
    prk = kdf.extract(enc + response_nonce, secret)
    return kdf.expand(prk, b"key", aead.Nk), kdf.expand(prk, b"nonce", aead.Nn)


class PendingRequest:
    """Two-step encapsulation: ``enc`` is known before the request is sealed (needed for client auth)."""

    def __init__(self, cfg: KeyConfig, suite: tuple[int, int] | None = None):
        kdf_id, aead_id = suite or _preferred_suite(cfg)
        if (kdf_id, aead_id) not in [tuple(s) for s in cfg.suites]:
            raise InvalidKeyError("suite not offered by this key config")
        self._suite = _suite(cfg, kdf_id, aead_id)
        self._hdr = _header(cfg, kdf_id, aead_id)
        self.enc, self._ctx = self._suite.setup_sender(cfg.public_key, REQUEST_LABEL + b"\x00" + self._hdr)
        self._used = False

    def seal(self, request: bytes) -> tuple[bytes, ClientResponseContext]:
        if self._used:
            raise PQCError("a PendingRequest can seal only one request")
        self._used = True
        ct = self._ctx.seal(bytes(request), b"")
        return self._hdr + self.enc + ct, ClientResponseContext(self._suite, self._ctx, self.enc)


def _preferred_suite(cfg: KeyConfig) -> tuple[int, int]:
    for s in cfg.suites:
        try:
            hpke.kdf_by_id(s[0]), hpke.aead_by_id(s[1])
            if s[1] != hpke.AEAD_EXPORT_ONLY.id:
                return tuple(s)
        except InvalidKeyError:
            continue
    raise InvalidKeyError("no supported cipher suite in key config")


def encapsulate_request(cfg: KeyConfig, request: bytes, suite: tuple[int, int] | None = None
                        ) -> tuple[bytes, ClientResponseContext]:
    return PendingRequest(cfg, suite).seal(request)


# --------------------------------------------------------------------------- #
# Gateway side
# --------------------------------------------------------------------------- #
@dataclass
class GatewayKey:
    key_id: int
    kem_id: int
    private_key: bytes = field(repr=False)
    suites: tuple = DEFAULT_SUITES
    created_at: int = 0
    not_after: int = 0  # 0 = no expiry

    @property
    def config(self) -> KeyConfig:
        return KeyConfig(self.key_id, self.kem_id, hpke.kem_by_id(self.kem_id).public_key(self.private_key),
                         tuple(self.suites))

    def expired(self, now: float | None = None) -> bool:
        return bool(self.not_after) and (now or time.time()) > self.not_after

    @classmethod
    def generate(cls, key_id: int, kem: hpke.Kem = hpke.KEM_XWING, suites=DEFAULT_SUITES,
                 lifetime: int = 0) -> "GatewayKey":
        sk, _ = kem.generate()
        now = int(time.time())
        return cls(key_id, kem.id, sk, tuple(tuple(s) for s in suites), now, now + lifetime if lifetime else 0)


class ServerResponseContext:
    def __init__(self, suite: hpke.Suite, ctx: hpke.Context, enc: bytes):
        self._suite, self._ctx, self.enc = suite, ctx, enc

    def encapsulate(self, response: bytes) -> bytes:
        aead = self._suite.aead
        nonce = os.urandom(max(aead.Nn, aead.Nk))
        key, iv = _response_keys(self._ctx, self._suite, self.enc, nonce)
        return nonce + aead.seal(key, iv, b"", bytes(response))


def decapsulate_request(keys: dict[int, GatewayKey], enc_request: bytes
                        ) -> tuple[bytes, ServerResponseContext, GatewayKey]:
    enc_request = bytes(enc_request)
    if len(enc_request) < 7:
        raise DecryptionError("encapsulated request too short")
    key_id, kem_id, kdf_id, aead_id = struct.unpack(">BHHH", enc_request[:7])
    gk = keys.get(key_id)
    if gk is None or gk.kem_id != kem_id or (kdf_id, aead_id) not in [tuple(s) for s in gk.suites] or gk.expired():
        raise UnknownKeyError("unknown or expired key configuration")
    s = hpke.Suite(hpke.kem_by_id(kem_id), hpke.kdf_by_id(kdf_id), hpke.aead_by_id(aead_id))
    nenc = s.kem.Nenc
    if len(enc_request) < 7 + nenc + s.aead.Nt:
        raise DecryptionError("encapsulated request too short")
    enc, ct = enc_request[7:7 + nenc], enc_request[7 + nenc:]
    ctx = s.setup_recipient(enc, gk.private_key, REQUEST_LABEL + b"\x00" + enc_request[:7])
    return ctx.open(ct, b""), ServerResponseContext(s, ctx, enc), gk


# --------------------------------------------------------------------------- #
# Key ring (rotation) and signed bundles
# --------------------------------------------------------------------------- #
class KeyRing:
    """The gateway's HPKE keys. Newest first. Persisted as JSON (mode 0600).

    ``rotate()`` adds a fresh key and drops keys that expired more than ``grace`` seconds ago, so
    clients holding the previous bundle keep working until it expires.
    """

    def __init__(self, keys: list[GatewayKey] | None = None):
        self.keys: list[GatewayKey] = list(keys or [])

    def by_id(self) -> dict[int, GatewayKey]:
        return {k.key_id: k for k in self.keys}

    def active(self, now: float | None = None) -> list[GatewayKey]:
        return [k for k in self.keys if not k.expired(now)]

    def rotate(self, kem: hpke.Kem = hpke.KEM_XWING, lifetime: int = 7 * 86400, grace: int = 86400) -> GatewayKey:
        now = time.time()
        self.keys = [k for k in self.keys if not (k.not_after and now > k.not_after + grace)]
        used = {k.key_id for k in self.keys}
        start = (self.keys[0].key_id + 1) if self.keys else 1
        for i in range(256):
            kid = (start + i) % 256
            if kid not in used:
                break
        else:
            raise ConfigurationError("no free key id (256 live keys)")
        k = GatewayKey.generate(kid, kem, lifetime=lifetime)
        self.keys.insert(0, k)
        return k

    def to_dict(self) -> dict:
        return {"type": "pqchannel-ohttp-keyring", "keys": [
            {"key_id": k.key_id, "kem_id": k.kem_id, "private_key": base64.b64encode(k.private_key).decode(),
             "suites": [list(s) for s in k.suites], "created_at": k.created_at, "not_after": k.not_after}
            for k in self.keys]}

    @classmethod
    def from_dict(cls, d: dict) -> "KeyRing":
        try:
            return cls([GatewayKey(int(k["key_id"]), int(k["kem_id"]), base64.b64decode(k["private_key"], validate=True),
                                   tuple(tuple(s) for s in k["suites"]), int(k.get("created_at", 0)),
                                   int(k.get("not_after", 0))) for k in d["keys"]])
        except (KeyError, TypeError, ValueError) as exc:
            raise InvalidKeyError(f"malformed key ring: {type(exc).__name__}") from None

    def save(self, path: str | os.PathLike) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.to_dict(), f, indent=2)
        os.replace(tmp, path)

    @classmethod
    def load(cls, path: str | os.PathLike) -> "KeyRing":
        try:
            return cls.from_dict(json.loads(Path(path).read_text()))
        except OSError as exc:
            raise ConfigurationError(f"cannot read key ring {path}: {exc.strerror}") from None


@dataclass(frozen=True)
class KeyBundle:
    issued_at: int
    expires_at: int
    keys_blob: bytes            # application/ohttp-keys, exactly as signed
    signer_public_key: bytes
    signature: bytes = b""

    @property
    def configs(self) -> list[KeyConfig]:
        return decode_key_list(self.keys_blob)

    def _signed_part(self) -> bytes:
        return (BUNDLE_MAGIC + bytes([BUNDLE_VERSION])
                + struct.pack(">QQI", self.issued_at, self.expires_at, len(self.keys_blob)) + self.keys_blob
                + struct.pack(">H", len(self.signer_public_key)) + self.signer_public_key)

    def encode(self) -> bytes:
        return self._signed_part() + struct.pack(">H", len(self.signature)) + self.signature

    @classmethod
    def create(cls, configs, signer: Signer, lifetime: int = 7 * 86400) -> "KeyBundle":
        now = int(time.time())
        b = cls(now, now + lifetime, encode_key_list(configs), signer.public_key)
        return cls(b.issued_at, b.expires_at, b.keys_blob, b.signer_public_key,
                   signer.sign(b._signed_part(), BUNDLE_CONTEXT))

    @classmethod
    def decode(cls, data: bytes) -> "KeyBundle":
        data = bytes(data)
        try:
            if data[:4] != BUNDLE_MAGIC or data[4] != BUNDLE_VERSION:
                raise InvalidKeyError("not a PQC-2 key bundle")
            issued, expires, klen = struct.unpack(">QQI", data[5:25])
            i = 25
            keys = data[i:i + klen]
            if len(keys) != klen:
                raise InvalidKeyError("truncated key bundle")
            i += klen
            (plen,) = struct.unpack(">H", data[i:i + 2])
            pk = data[i + 2:i + 2 + plen]
            i += 2 + plen
            (slen,) = struct.unpack(">H", data[i:i + 2])
            sig = data[i + 2:i + 2 + slen]
            if len(pk) != plen or len(sig) != slen or i + 2 + slen != len(data):
                raise InvalidKeyError("malformed key bundle")
        except (struct.error, IndexError):
            raise InvalidKeyError("truncated key bundle") from None
        return cls(issued, expires, keys, pk, sig)

    def verify(self, pinned_fingerprint: str, now: float | None = None, max_skew: int = 300) -> list[KeyConfig]:
        """Check the pin, the signature and the validity period. Returns the usable configs."""
        if fingerprint(self.signer_public_key) != pinned_fingerprint.lower().replace(":", ""):
            raise InvalidSignatureError("key bundle signer fingerprint MISMATCH - possible impersonation")
        sign.verify(self.signer_public_key, self._signed_part(), self.signature, BUNDLE_CONTEXT)
        now = time.time() if now is None else now
        if now + max_skew < self.issued_at or now > self.expires_at:
            raise InvalidSignatureError("key bundle is expired or not yet valid")
        configs = self.configs
        if not configs:
            raise InvalidKeyError("key bundle contains no supported key configuration")
        return configs


class GatewayKeys:
    """Thread-safe holder for the gateway's key ring + signed bundle, reloaded when the files change."""

    def __init__(self, keyring_path: str | os.PathLike | None = None, bundle_path: str | os.PathLike | None = None,
                 keyring: KeyRing | None = None, bundle: bytes | None = None):
        self.keyring_path = Path(keyring_path) if keyring_path else None
        self.bundle_path = Path(bundle_path) if bundle_path else None
        self._lock = threading.Lock()
        self._mtimes = (None, None)
        self._ring = keyring or KeyRing()
        self._bundle = bundle
        self._by_id = self._ring.by_id()
        self.reload_if_changed()

    def _stat(self):
        return tuple(p.stat().st_mtime_ns if p and p.exists() else None for p in (self.keyring_path, self.bundle_path))

    def reload_if_changed(self) -> None:
        if not (self.keyring_path or self.bundle_path):
            return
        m = self._stat()
        if m == self._mtimes:
            return
        with self._lock:
            if self.keyring_path:
                self._ring = KeyRing.load(self.keyring_path)
                self._by_id = self._ring.by_id()
            if self.bundle_path and self.bundle_path.exists():
                self._bundle = self.bundle_path.read_bytes()
            self._mtimes = m

    @property
    def by_id(self) -> dict[int, GatewayKey]:
        self.reload_if_changed()
        return self._by_id

    def key_list(self) -> bytes:
        self.reload_if_changed()
        return encode_key_list([k.config for k in self._ring.active()])

    def bundle(self) -> bytes | None:
        self.reload_if_changed()
        return self._bundle
