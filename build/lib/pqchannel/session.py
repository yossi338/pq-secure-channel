"""
Compact post-quantum sessions for IoT and messaging (any transport: MQTT, CoAP, LoRaWAN, BLE,
queues, WebSocket, raw TCP/UDP).

One post-quantum key exchange per session (the *hello*, ~1.2 KB with X-Wing), then every message
costs only 34 bytes on top of the payload. The broker, gateway or cloud in the middle carries bytes
it cannot read, even if it terminates TLS.

    from pqchannel import kem, session

    # provisioning: the server key pair lives on the server; its public key is burned into devices
    server_keys = kem.generate_keypair()

    # device (psk: a 32-byte per-device secret burned in at the factory; optional)
    dev, hello = session.DeviceSession.connect(server_keys.public_key, device_id=b"meter-0042", psk=device_psk)
    publish("dev/meter-0042/hello", hello)
    publish("dev/meter-0042/up", dev.seal(b'{"kwh": 12.7}', aad=b"dev/meter-0042/up"))

    # server
    server = session.SessionServer(server_keys.private_key, device_psks={b"meter-0042": device_psk})
    s = server.accept(hello)
    s, data = server.open(message, aad=b"dev/meter-0042/up")       # any device, any session
    command = s.seal(b'{"interval": 60}', aad=b"dev/meter-0042/down")
    # device: dev.open(command, aad=b"dev/meter-0042/down")

Construction (wire version 1)
-----------------------------
hello  = 0x01 | 0x01 | session_id(8) | kem_scheme(1) | auth(1: 0x00 none, 0x01 psk) |
         t(8, unix seconds, 0 = none) | len(device_id)(1) | device_id | enc | tag(16) | [signature]
         enc, ctx = HPKE.SetupBaseS(server_pk, info = "pqchannel session v1" || hello[:before enc])
                    or, with auth = psk, HPKE.SetupPSKS(..., psk = device psk, psk_id = device_id)
         k_up   = ctx.Export("pqchannel session up",   32)
         k_down = ctx.Export("pqchannel session down", 32)
         tag    = AES-256-GCM(k_up, nonce = 0, aad = hello[:before tag], "")   (key confirmation)
         signature (optional, device authentication) = sign(device_key, hello[:before signature],
                                                           context = "pqchannel session hello v1")
message = 0x01 | type(1: 0x02 up, 0x03 down) | session_id(8) | counter(8) | AES-256-GCM(
         k_dir, nonce = 0x00000000 || counter, aad = header(18) || application aad, payload)

* Server authentication: only the holder of the server's private KEM key can derive the keys; the
  device pins the server's public key (from provisioning).
* Device authentication (optional), two ways:
  - PSK (``psk=``): a per-device 32-byte secret enters the HPKE key schedule (RFC 9180 mode_psk).
    Only a device holding it can produce a valid hello tag. Costs 0 extra bytes (hello ~1.2 KB).
  - Signature (``signing_key=``): the hello is signed with the device's signing key (hybrid
    Ed25519 + ML-DSA by default, ~3.4 KB); the server keeps only public keys.
  Both can be combined. The server checks against its list of known devices.
* Integrity and replay: every message is authenticated; a 64-message sliding window per direction
  rejects duplicates (e.g. MQTT QoS 1 redelivery) and anything older than the window, while still
  accepting moderate reordering. Hellos carry a timestamp and are accepted once.
* Without timestamps (``timestamp=False`` / ``max_hello_age=None``), a hello is rejected only while
  its session is still held; a server that restarts or evicts sessions could then accept a replayed
  hello and its old messages once more. Use timestamps wherever the device has a clock.
* Counters live in memory. After a reboot the device must send a new hello (new session keys), so a
  counter is never reused under the same key.
* No forward secrecy against later theft of the *server's* KEM private key: rotate it (devices can
  hold the current and the next public key) and keep it in an HSM / KMS where possible.

Status: like the rest of the project, not yet externally reviewed.
"""
from __future__ import annotations

import os
import struct
import threading
import time
from collections import OrderedDict
from typing import Callable, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import _schemes as S
from . import sign as _sign
from .envelope import suite_for
from .errors import DecryptionError, InvalidKeyError, InvalidSignatureError, PQCError, ReplayError

__all__ = ["DeviceSession", "ServerSession", "SessionServer", "MESSAGE_OVERHEAD", "UnknownSessionError"]

VERSION = 0x01
T_HELLO, T_UP, T_DOWN = 0x01, 0x02, 0x03
AUTH_NONE, AUTH_PSK = 0x00, 0x01
_HELLO_FIXED = 2 + 8 + 1 + 1 + 8 + 1      # up to and including len(device_id)
INFO = b"pqchannel session v1\x00"
EXP_UP, EXP_DOWN = b"pqchannel session up", b"pqchannel session down"
SIG_CONTEXT = b"pqchannel session hello v1"
TAG_LEN = 16
_MSG_HDR = struct.Struct(">BB8sQ")          # version, type, session_id, counter
MESSAGE_OVERHEAD = _MSG_HDR.size + TAG_LEN  # 34 bytes
WINDOW = 64
MAX_COUNTER = (1 << 48) - 1
_ZERO_NONCE = bytes(12)


class UnknownSessionError(PQCError):
    """The message belongs to a session the server does not know (expired, evicted or restarted).
    The device should send a new hello."""


def _nonce(counter: int) -> bytes:
    return b"\x00\x00\x00\x00" + counter.to_bytes(8, "big")


def _derive(ctx) -> tuple[bytes, bytes]:
    return ctx.export(EXP_UP, 32), ctx.export(EXP_DOWN, 32)


class _Window:
    """Sliding replay window: accepts each counter once, tolerates reordering within WINDOW."""

    def __init__(self) -> None:
        self.top = -1
        self.bits = 0

    def check(self, n: int) -> None:
        if n > self.top:
            return
        if self.top - n >= WINDOW or (self.bits >> (self.top - n)) & 1:
            raise ReplayError("duplicate or too old message")

    def mark(self, n: int) -> None:
        if n > self.top:
            shift = n - self.top
            self.bits = ((self.bits << shift) | 1) & ((1 << WINDOW) - 1) if shift < WINDOW else 1
            self.top = n
        else:
            self.bits |= 1 << (self.top - n)


class _Channel:
    """Keys, counters and replay state shared by both ends."""

    def __init__(self, session_id: bytes, send_key: bytes, recv_key: bytes, send_type: int, recv_type: int,
                 first_counter: int) -> None:
        self.session_id = session_id
        self._send, self._recv = AESGCM(send_key), AESGCM(recv_key)
        self._send_type, self._recv_type = send_type, recv_type
        self._counter = first_counter
        self._window = _Window()
        self._lock = threading.Lock()
        self.last_seen = time.monotonic()

    def seal(self, payload: bytes, aad: bytes = b"") -> bytes:
        with self._lock:
            n = self._counter
            if n > MAX_COUNTER:
                raise PQCError("session message limit reached: start a new session")
            self._counter += 1
        hdr = _MSG_HDR.pack(VERSION, self._send_type, self.session_id, n)
        return hdr + self._send.encrypt(_nonce(n), bytes(payload), hdr + bytes(aad))

    def open(self, message: bytes, aad: bytes = b"") -> bytes:
        message = bytes(message)
        if len(message) < MESSAGE_OVERHEAD:
            raise DecryptionError("message too short")
        ver, typ, sid, n = _MSG_HDR.unpack_from(message)
        if ver != VERSION or typ != self._recv_type or sid != self.session_id or n > MAX_COUNTER:
            raise DecryptionError("message is not for this session or direction")
        with self._lock:
            self._window.check(n)
        try:
            pt = self._recv.decrypt(_nonce(n), message[_MSG_HDR.size:], message[:_MSG_HDR.size] + bytes(aad))
        except InvalidTag:
            raise DecryptionError("message authentication failed (modified data, wrong key or wrong aad)") from None
        with self._lock:
            self._window.check(n)  # re-check: another thread may have accepted the same counter meanwhile
            self._window.mark(n)
            self.last_seen = time.monotonic()
        return pt


class DeviceSession(_Channel):
    """The device (client) end. Create with :meth:`connect`; send the returned hello first."""

    def __init__(self, session_id: bytes, k_up: bytes, k_down: bytes) -> None:
        # counter 0 of the up direction is used by the hello's key-confirmation tag
        super().__init__(session_id, k_up, k_down, T_UP, T_DOWN, first_counter=1)

    @classmethod
    def connect(cls, server_public_key: bytes, device_id: bytes = b"", signing_key: bytes | None = None,
                timestamp: bool | int = True, psk: bytes | None = None) -> tuple["DeviceSession", bytes]:
        """Start a session. Returns ``(session, hello)``; deliver ``hello`` to the server once.

        Device authentication, if the server requires it: ``psk`` (the device's 32+ byte secret,
        compact) and/or ``signing_key`` (the device's private signing key from ``sign.generate_keypair()``).
        ``timestamp``: True = now, an int = that Unix time (for devices with their own clock source),
        ``False`` for devices without a reliable clock
        (the server must then accept hellos without a time, see ``SessionServer(max_hello_age=None)``).
        """
        device_id = bytes(device_id)
        if len(device_id) > 255:
            raise InvalidKeyError("device_id must be at most 255 bytes")
        if psk is not None:
            if len(psk) < 32:
                raise InvalidKeyError("psk must be at least 32 random bytes")
            if not device_id:
                raise InvalidKeyError("psk authentication needs a device_id")
        scheme, pk = S.parse(server_public_key, S.KIND_KEM_PUBLIC, S.KEM_SCHEMES, lambda s: s.public_key_len)
        if scheme.legacy:
            raise InvalidKeyError(f"{scheme.name} keys are read-only in v0.3; generate a new key pair")
        sid = os.urandom(8)
        t = int(time.time()) if timestamp is True else 0 if timestamp is False else int(timestamp)
        if not 0 <= t < 1 << 63:
            raise InvalidKeyError("timestamp out of range")
        auth = AUTH_PSK if psk is not None else AUTH_NONE
        prefix = bytes([VERSION, T_HELLO]) + sid + bytes([scheme.id, auth]) + t.to_bytes(8, "big") \
            + bytes([len(device_id)]) + device_id
        psk_args = {"psk": bytes(psk), "psk_id": device_id} if psk is not None else {}
        enc, ctx = suite_for(scheme).setup_sender(pk, info=INFO + prefix, **psk_args)
        k_up, k_down = _derive(ctx)
        body = prefix + enc
        hello = body + AESGCM(k_up).encrypt(_nonce(0), b"", body)
        if signing_key is not None:
            hello += _sign.sign(signing_key, hello, context=SIG_CONTEXT)
        return cls(sid, k_up, k_down), hello


class ServerSession(_Channel):
    """The server end of one device session (returned by :class:`SessionServer`)."""

    def __init__(self, session_id: bytes, device_id: bytes, authenticated: bool, k_up: bytes, k_down: bytes):
        super().__init__(session_id, k_down, k_up, T_DOWN, T_UP, first_counter=0)
        self._window.mark(0)  # counter 0 (up) was the hello tag
        self.device_id = device_id
        self.authenticated = authenticated


class SessionServer:
    """Accepts hellos and keeps the sessions of many devices.

    ``device_keys``: device_id -> device public signing key. ``device_psks``: device_id -> the
    device's PSK. Each may also be a function ``device_id -> value or None`` (e.g. a database or KMS
    lookup). ``require_device_auth=True`` (the default when either is given) rejects hellos that
    carry neither a valid PSK nor a valid signature from a known device.
    ``max_hello_age``: seconds; ``None`` also accepts hellos without a timestamp.
    """

    def __init__(self, private_key: bytes, device_keys: Mapping[bytes, bytes] | Callable[[bytes], bytes | None]
                 | None = None, require_device_auth: bool | None = None, max_hello_age: float | None = 300,
                 device_psks: Mapping[bytes, bytes] | Callable[[bytes], bytes | None] | None = None,
                 max_sessions: int = 100_000, idle_timeout: float | None = 24 * 3600) -> None:
        self._scheme, self._sk = S.parse(private_key, S.KIND_KEM_PRIVATE, S.KEM_SCHEMES, lambda s: s.private_key_len)
        self._lookup = self._table(device_keys)
        self._psk_lookup = self._table(device_psks)
        self.require_device_auth = (device_keys is not None or device_psks is not None) \
            if require_device_auth is None else require_device_auth
        self.max_hello_age = max_hello_age
        self.max_sessions, self.idle_timeout = max_sessions, idle_timeout
        self._sessions: OrderedDict[bytes, ServerSession] = OrderedDict()
        self._recent_hellos: OrderedDict[bytes, float] = OrderedDict()   # sid -> accepted at (wall clock)
        self._lock = threading.Lock()

    @staticmethod
    def _table(source):
        if callable(source):
            return source
        table = {bytes(k): v for k, v in (source or {}).items()}
        return table.get

    # -- hellos ------------------------------------------------------------------------------------
    def accept(self, hello: bytes) -> ServerSession:
        """Verify a hello and create the session. Raises DecryptionError / InvalidSignatureError /
        ReplayError; error messages do not say which check failed beyond that."""
        hello = bytes(hello)
        scheme = self._scheme
        fixed = _HELLO_FIXED
        if len(hello) < fixed or hello[0] != VERSION or hello[1] != T_HELLO:
            raise DecryptionError("not a session hello")
        sid, scheme_id, auth = hello[2:10], hello[10], hello[11]
        t = int.from_bytes(hello[12:20], "big")
        id_len = hello[20]
        enc_start = fixed + id_len
        enc_end = enc_start + scheme.ciphertext_len
        tag_end = enc_end + TAG_LEN
        if scheme_id != scheme.id or auth not in (AUTH_NONE, AUTH_PSK) or len(hello) < tag_end:
            raise DecryptionError("hello does not match the server key")
        device_id = hello[fixed:enc_start]
        prefix, enc = hello[:enc_start], hello[enc_start:enc_end]
        signature = hello[tag_end:]

        if t == 0:
            if self.max_hello_age is not None:
                raise ReplayError("hello without timestamp")
        elif self.max_hello_age is not None and abs(time.time() - t) > self.max_hello_age:
            raise ReplayError("hello too old (or device clock wrong)")

        psk_args = {}
        if auth == AUTH_PSK:
            psk = self._psk_lookup(bytes(device_id)) if device_id else None
            if psk is None:
                raise InvalidSignatureError("unknown device")
            psk_args = {"psk": bytes(psk), "psk_id": bytes(device_id)}
        try:
            ctx = suite_for(scheme).setup_recipient(enc, self._sk, info=INFO + prefix, **psk_args)
            k_up, k_down = _derive(ctx)
            AESGCM(k_up).decrypt(_nonce(0), hello[enc_end:tag_end], hello[:enc_end])
        except (InvalidTag, PQCError, ValueError):
            raise DecryptionError("hello authentication failed") from None

        authenticated = auth == AUTH_PSK   # the tag verified, so the device holds the PSK
        if signature:
            pub = self._lookup(device_id)
            if pub is None:
                raise InvalidSignatureError("unknown device")
            _sign.verify(pub, hello[:tag_end], signature, context=SIG_CONTEXT)
            authenticated = True
        if self.require_device_auth and not authenticated:
            raise InvalidSignatureError("device authentication required")

        s = ServerSession(sid, device_id, authenticated, k_up, k_down)
        with self._lock:
            self._expire()
            if sid in self._sessions or sid in self._recent_hellos:
                raise ReplayError("hello already accepted")
            self._sessions[sid] = s
            if self.max_hello_age is not None:
                self._recent_hellos[sid] = time.time()
            while len(self._sessions) > self.max_sessions:
                self._sessions.popitem(last=False)
        return s

    # -- messages ----------------------------------------------------------------------------------
    def session_for(self, message: bytes) -> ServerSession:
        if len(message) < _MSG_HDR.size:
            raise DecryptionError("message too short")
        with self._lock:
            s = self._sessions.get(bytes(message[2:10]))
            if s is not None:
                self._sessions.move_to_end(s.session_id)
        if s is None:
            raise UnknownSessionError("unknown session: the device must send a new hello")
        return s

    def open(self, message: bytes, aad: bytes = b"") -> tuple[ServerSession, bytes]:
        """Decrypt an up message from any known session. Returns ``(session, payload)``."""
        s = self.session_for(message)
        return s, s.open(message, aad)

    def close(self, session_id: bytes) -> None:
        with self._lock:
            self._sessions.pop(bytes(session_id), None)

    def __len__(self) -> int:
        return len(self._sessions)

    def _expire(self) -> None:
        if self.max_hello_age is not None:
            # a hello older than 2 x max_hello_age is rejected by its timestamp anyway
            horizon = time.time() - 2 * self.max_hello_age
            while self._recent_hellos and next(iter(self._recent_hellos.values())) < horizon:
                self._recent_hellos.popitem(last=False)
        if self.idle_timeout is None:
            return
        now = time.monotonic()
        for sid in [k for k, v in self._sessions.items() if now - v.last_seen > self.idle_timeout]:
            del self._sessions[sid]
