"""
Edge box for legacy devices: post-quantum TCP tunnel built on :mod:`pqchannel.session`.

A legacy device that can never get new firmware speaks plain TCP (MQTT on 1883, Modbus/TCP on
502, ...). A small box next to it runs ``wrap``; the backend side runs ``unwrap``::

    device --plain TCP--> [wrap] ==== untrusted network (PQ protected) ====> [unwrap] --plain TCP--> upstream

* ``wrap`` listens locally, opens one tunnel connection per device connection and sends a session
  hello (pins the unwrap server's KEM public key; optionally signs the hello with a device key).
* ``unwrap`` holds the server KEM private key, accepts the hello and forwards plaintext to a fixed
  upstream host:port (never chosen by the remote side).

Tunnel wire format (all integers big-endian)::

    frame   = length(4) | body            (length <= MAX_FRAME, else the connection is closed)
    first frame wrap -> unwrap: body = session hello
    then:   body = session message (34 bytes overhead), plaintext = type(1) | data
            type 0x00 = data (<= 16 KiB), 0x01 = FIN (end of this direction, no data)
    aad     = b"pqchannel edge v1|" + device_id + b"|up"   (wrap -> unwrap)
              b"pqchannel edge v1|" + device_id + b"|down" (unwrap -> wrap)

The FIN is authenticated, so a TCP close without FIN is reported as truncation, not as a clean end.
Any authentication, replay or framing error closes both sides of the connection. Unwrap requires
device authentication unless explicitly disabled, and rejects replayed recorded connections (LRU of
session ids, server start-time check, optional persistent replay cache) before reaching the upstream.

Status: prototype, not externally reviewed.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import itertools
import json
import logging
import os
import stat
import time
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from .errors import ConfigurationError, DecryptionError, InvalidKeyError, InvalidSignatureError, PQCError, ReplayError
from . import session as _session

__all__ = [
    "EdgeLimits", "EdgeWrap", "EdgeUnwrap", "EdgeError", "FrameError", "TruncationError",
    "MAX_CHUNK", "MAX_FRAME", "aad_for", "read_frame", "write_frame",
    "save_server_key", "load_server_private", "load_server_public", "load_device_key", "load_devices",
    "parse_hostport",
]

log = logging.getLogger("pqchannel.edge")

AAD_PREFIX = b"pqchannel edge v1|"
T_DATA, T_FIN = 0x00, 0x01
MAX_CHUNK = 16 * 1024
MAX_FRAME = 64 * 1024 + 34            # 64 KiB + session MESSAGE_OVERHEAD; also bounds the hello
_LEN_BYTES = 4


class EdgeError(PQCError):
    """Tunnel-level failure (framing, truncation, protocol violation, timeout)."""


class FrameError(EdgeError):
    """Malformed or oversize frame."""


class TruncationError(EdgeError):
    """The peer closed the TCP connection without an authenticated FIN."""


class _IdleTimeout(EdgeError):
    pass


def aad_for(device_id: bytes, direction: str) -> bytes:
    if direction not in ("up", "down"):
        raise ValueError("direction must be 'up' or 'down'")
    return AAD_PREFIX + bytes(device_id) + b"|" + direction.encode()


# --- framing --------------------------------------------------------------------------------------
async def read_frame(reader: asyncio.StreamReader, max_size: int = MAX_FRAME) -> bytes | None:
    """Read one length-prefixed frame. Returns None on EOF at a frame boundary."""
    try:
        hdr = await reader.readexactly(_LEN_BYTES)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise FrameError("connection closed inside a frame header") from None
    n = int.from_bytes(hdr, "big")
    if n == 0 or n > max_size:
        raise FrameError("frame size out of bounds")
    try:
        return await reader.readexactly(n)
    except asyncio.IncompleteReadError:
        raise FrameError("connection closed inside a frame") from None


def write_frame(writer: asyncio.StreamWriter, body: bytes, max_size: int = MAX_FRAME) -> None:
    if not 0 < len(body) <= max_size:
        raise FrameError("frame size out of bounds")
    writer.write(len(body).to_bytes(_LEN_BYTES, "big") + body)


# --- limits / helpers -----------------------------------------------------------------------------
@dataclass
class EdgeLimits:
    max_connections: int = 256          # concurrent tunnelled connections
    connect_timeout: float = 10.0       # TCP connect to the next hop, and hello wait on unwrap
    idle_timeout: float | None = 300.0  # no bytes in either direction -> close (None = off)
    max_hello_age: float = 300.0        # seconds (unwrap, when clocks are required)
    restart_skew: float = 5.0           # unwrap rejects hellos older than its start time minus this
    max_replay_ids: int = 1_000_000     # accepted session ids remembered (LRU) by unwrap


@dataclass
class _Activity:
    last: float = field(default_factory=time.monotonic)

    def touch(self) -> None:
        self.last = time.monotonic()


def _reason(exc: BaseException) -> str:
    """Fixed, sanitized label for logs and stats (never key material, never plaintext)."""
    if isinstance(exc, FrameError):
        return "bad frame"
    if isinstance(exc, TruncationError):
        return "truncated stream"
    if isinstance(exc, _IdleTimeout):
        return "idle timeout"
    if isinstance(exc, ReplayError):
        return "replay"
    if isinstance(exc, InvalidSignatureError):
        return "device authentication failed"
    if isinstance(exc, DecryptionError):
        return "authentication failed"
    if isinstance(exc, EdgeError):
        return "protocol violation"
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return "timeout"
    if isinstance(exc, (ConnectionError, OSError)):
        return "connection error"
    if isinstance(exc, PQCError):
        return "crypto error"
    return "internal error"


def _abort(writer: asyncio.StreamWriter | None) -> None:
    if writer is not None:
        if not writer.is_closing():
            writer.transport.abort()
        writer.close()   # marks the StreamWriter closed (no-op on the aborted transport)


async def _close(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    try:
        writer.close()
        await writer.wait_closed()
    except (ConnectionError, OSError):
        pass


async def _plain_to_tunnel(plain: asyncio.StreamReader, tunnel: asyncio.StreamWriter, seal, aad: bytes,
                           act: _Activity) -> None:
    """Read plaintext, send sealed data frames, then an authenticated FIN at EOF."""
    while True:
        chunk = await plain.read(MAX_CHUNK)
        act.touch()
        if not chunk:
            write_frame(tunnel, seal(bytes([T_FIN]), aad))
            await tunnel.drain()
            return
        write_frame(tunnel, seal(bytes([T_DATA]) + chunk, aad))
        await tunnel.drain()


async def _tunnel_to_plain(tunnel: asyncio.StreamReader, plain: asyncio.StreamWriter, open_, aad: bytes,
                           act: _Activity) -> None:
    """Read frames, verify and forward data; propagate FIN as a TCP half-close."""
    while True:
        frame = await read_frame(tunnel)
        act.touch()
        if frame is None:
            raise TruncationError("peer closed without FIN")
        pt = open_(frame, aad)
        if not pt:
            raise EdgeError("empty record")
        if pt[0] == T_DATA and len(pt) > 1:
            plain.write(pt[1:])
            await plain.drain()
        elif pt[0] == T_FIN and len(pt) == 1:
            if plain.can_write_eof():
                plain.write_eof()
            return
        else:
            raise EdgeError("unknown record type")


async def _run_pumps(coros, act: _Activity, idle_timeout: float | None) -> None:
    """Run both directions; raise the first error; enforce the idle timeout."""
    tasks = {asyncio.ensure_future(c) for c in coros}
    tick = 1.0 if idle_timeout is None else max(0.05, min(1.0, idle_timeout / 4))
    try:
        pending = tasks
        while pending:
            done, pending = await asyncio.wait(pending, timeout=tick, return_when=asyncio.FIRST_COMPLETED)
            for t in done:
                exc = t.exception()
                if exc is not None:
                    raise exc
            if idle_timeout is not None and time.monotonic() - act.last > idle_timeout:
                raise _IdleTimeout("idle")
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


class _EdgeServerBase:
    role = "edge"

    def __init__(self, limits: EdgeLimits | None) -> None:
        self.limits = limits or EdgeLimits()
        self.stats: Counter[str] = Counter()
        self._active = 0
        self._ids = itertools.count(1)
        self._server: asyncio.base_events.Server | None = None
        self._handlers: set[asyncio.Task] = set()

    async def start(self, host: str, port: int) -> tuple[str, int]:
        self._server = await asyncio.start_server(self._entry, host, port, limit=MAX_FRAME * 2)
        addr = self._server.sockets[0].getsockname()
        return addr[0], addr[1]

    async def serve_forever(self) -> None:
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        for t in list(self._handlers):
            t.cancel()
        await asyncio.gather(*self._handlers, return_exceptions=True)

    @property
    def active(self) -> int:
        return self._active

    async def _entry(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        cid = next(self._ids)
        if self._active >= self.limits.max_connections:
            self.stats["rejected: too many connections"] += 1
            log.warning("%s conn %d: refused (max %d connections)", self.role, cid, self.limits.max_connections)
            _abort(writer)
            return
        self._active += 1
        task = asyncio.current_task()
        if task is not None:
            self._handlers.add(task)
        try:
            await self._handle(cid, reader, writer)
        finally:
            self._active -= 1
            if task is not None:
                self._handlers.discard(task)

    def _fail(self, cid: int, exc: BaseException, *writers) -> None:
        reason = _reason(exc)
        self.stats["error: " + reason] += 1
        log.warning("%s conn %d: closed: %s", self.role, cid, reason)
        for w in writers:
            _abort(w)

    async def _handle(self, cid, reader, writer):  # pragma: no cover - abstract
        raise NotImplementedError


# --- wrap (next to the legacy device) -------------------------------------------------------------
class EdgeWrap(_EdgeServerBase):
    """Accept plaintext TCP from the legacy device and tunnel it to :class:`EdgeUnwrap`."""

    role = "wrap"

    def __init__(self, server_public_key: bytes, server: tuple[str, int], device_id: bytes = b"",
                 signing_key: bytes | None = None, timestamp: bool = True, limits: EdgeLimits | None = None):
        super().__init__(limits)
        from . import _schemes as S

        S.parse(server_public_key, S.KIND_KEM_PUBLIC, S.KEM_SCHEMES, lambda s: s.public_key_len)  # fail early
        self._server_pub = bytes(server_public_key)
        self._next_hop = server
        self.device_id = bytes(device_id)
        if len(self.device_id) > 255:
            raise ConfigurationError("device_id must be at most 255 bytes")
        self._signing_key = signing_key
        self._timestamp = timestamp
        self._aad_up, self._aad_down = aad_for(self.device_id, "up"), aad_for(self.device_id, "down")

    async def _handle(self, cid, dev_r, dev_w):
        from .session import DeviceSession

        tun_w = None
        try:
            tun_r, tun_w = await asyncio.wait_for(
                asyncio.open_connection(*self._next_hop, limit=MAX_FRAME * 2), self.limits.connect_timeout)
            sess, hello = DeviceSession.connect(self._server_pub, self.device_id, self._signing_key,
                                                timestamp=self._timestamp)
            write_frame(tun_w, hello)
            await tun_w.drain()
            act = _Activity()
            await _run_pumps([_plain_to_tunnel(dev_r, tun_w, sess.seal, self._aad_up, act),
                              _tunnel_to_plain(tun_r, dev_w, sess.open, self._aad_down, act)],
                             act, self.limits.idle_timeout)
        except asyncio.CancelledError:
            _abort(dev_w)
            _abort(tun_w)
            raise
        except Exception as exc:  # noqa: BLE001 - every failure closes both sides
            self._fail(cid, exc, dev_w, tun_w)
            return
        self.stats["clean close"] += 1
        await _close(tun_w)
        await _close(dev_w)


# --- unwrap (next to the backend) -----------------------------------------------------------------
class _ReplayCache:
    """Bounded LRU of accepted hello session ids for the life of the process, optionally persisted
    to an append-only file (one hex id per line, fsynced before the connection is forwarded)."""

    def __init__(self, max_ids: int, path: str | os.PathLike | None = None) -> None:
        self.max_ids = max(1, int(max_ids))
        self._ids: OrderedDict[bytes, None] = OrderedDict()
        self._path = Path(path) if path is not None else None
        self._file = None
        if self._path is not None:
            lines: list[str] = []
            if self._path.exists():
                lines = self._path.read_text().split()
            for line in lines:
                try:
                    self._remember(bytes.fromhex(line))
                except ValueError:
                    continue   # ignore a torn last line
            if len(lines) > self.max_ids or len(lines) != len(self._ids):   # compact
                tmp = self._path.with_name(self._path.name + ".tmp")
                tmp.write_text("".join(i.hex() + "\n" for i in self._ids))
                os.replace(tmp, self._path)
            self._file = open(self._path, "a")

    def _remember(self, sid: bytes) -> None:
        self._ids[sid] = None
        self._ids.move_to_end(sid)
        while len(self._ids) > self.max_ids:
            self._ids.popitem(last=False)

    def __contains__(self, sid: bytes) -> bool:
        return sid in self._ids

    def __len__(self) -> int:
        return len(self._ids)

    def add(self, sid: bytes) -> None:
        """Record ``sid``; raise ReplayError if it was seen before."""
        if sid in self._ids:
            raise ReplayError("session id already used")
        self._remember(sid)
        if self._file is not None:
            self._file.write(sid.hex() + "\n")
            self._file.flush()
            os.fsync(self._file.fileno())

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None


class EdgeUnwrap(_EdgeServerBase):
    """Accept tunnels from :class:`EdgeWrap` and forward plaintext to a fixed upstream host:port.

    ``device_keys`` (device_id -> public signing key) is required unless
    ``allow_unauthenticated_devices=True``: otherwise anyone holding the (public) server key could
    reach the upstream. ``replay_cache``: optional file that persists accepted session ids across
    restarts (needed to stop hello replays after a restart in no-clock mode).
    """

    role = "unwrap"

    def __init__(self, private_key: bytes, upstream: tuple[str, int],
                 device_keys: Mapping[bytes, bytes] | None = None, allow_no_clock: bool = False,
                 limits: EdgeLimits | None = None, allow_unauthenticated_devices: bool = False,
                 replay_cache: str | os.PathLike | None = None):
        super().__init__(limits)
        from .session import SessionServer

        if device_keys is None and not allow_unauthenticated_devices:
            raise ConfigurationError("device_keys is required (or allow_unauthenticated_devices=True): "
                                     "without it anyone with the server public key reaches the upstream")
        self.upstream = upstream
        self.allow_no_clock = allow_no_clock
        self.started_at = time.time()
        # The edge manages session lifetime itself (closed at connection end, idle timeout on the
        # tunnel), so the session table must never expire or evict a live tunnel's session.
        self._sessions = SessionServer(
            private_key, device_keys=device_keys, require_device_auth=device_keys is not None,
            max_hello_age=None if allow_no_clock else self.limits.max_hello_age,
            max_sessions=1 << 62, idle_timeout=None, max_sessions_per_device=None)
        self._seen = _ReplayCache(self.limits.max_replay_ids, replay_cache)

    async def close(self) -> None:
        await super().close()
        self._seen.close()

    def _check_fresh(self, hello: bytes) -> None:
        """Reject hellos timestamped before this process started (a restart must not reopen the
        replay window of hellos recorded earlier). Field layout: see pqchannel.session."""
        # the timestamp is the 8 bytes before len(device_id), i.e. it ends 1 byte before _HELLO_FIXED
        t_end = _session._HELLO_FIXED - 1
        if self.allow_no_clock or len(hello) < _session._HELLO_FIXED:
            return   # no-clock: only the replay cache protects; malformed: accept() rejects it
        t = int.from_bytes(hello[t_end - 8:t_end], "big")
        if t and t < int(self.started_at - self.limits.restart_skew):   # t has 1 s resolution
            raise ReplayError("hello older than server start")

    async def _handle(self, cid, tun_r, tun_w):
        up_w = sess = None
        try:
            try:
                hello = await asyncio.wait_for(read_frame(tun_r), self.limits.connect_timeout)
                if hello is None:
                    raise TruncationError("closed before hello")
                self._check_fresh(hello)
                sess = self._sessions.accept(hello)
                self._seen.add(sess.session_id)   # before anything is forwarded
            except Exception as exc:  # noqa: BLE001
                self.stats["rejected hello"] += 1
                self._fail(cid, exc, tun_w)
                return
            aad_up, aad_down = aad_for(sess.device_id, "up"), aad_for(sess.device_id, "down")
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(*self.upstream),
                                                self.limits.connect_timeout)
            act = _Activity()
            await _run_pumps([_tunnel_to_plain(tun_r, up_w, sess.open, aad_up, act),
                              _plain_to_tunnel(up_r, tun_w, sess.seal, aad_down, act)],
                             act, self.limits.idle_timeout)
        except asyncio.CancelledError:
            _abort(tun_w)
            _abort(up_w)
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail(cid, exc, tun_w, up_w)
            return
        finally:
            if sess is not None:
                self._sessions.close(sess.session_id)
        self.stats["clean close"] += 1
        await _close(up_w)
        await _close(tun_w)


# --- key files ------------------------------------------------------------------------------------
SERVER_PRIVATE_TYPE = "pqchannel-edge-server-private"
SERVER_PUBLIC_TYPE = "pqchannel-edge-server-public"


def fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(b"pqchannel edge server v1\x00" + bytes(public_key)).hexdigest()


def _write_private(path: Path, record: dict, overwrite: bool) -> None:
    if path.exists() and not overwrite:
        raise ConfigurationError(f"{path} already exists; refusing to overwrite a private key")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(record, f, indent=2)


def _read_private(path: str | os.PathLike, expected_type: str) -> bytes:
    path = Path(path)
    try:
        if os.name == "posix" and path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise ConfigurationError(f"{path} is readable by group/others; chmod 600 it")
        d = json.loads(path.read_text())
        if d.get("type") != expected_type:
            raise InvalidKeyError(f"{path} is not a {expected_type} file")
        return base64.b64decode(d["private_key"], validate=True)
    except (ConfigurationError, InvalidKeyError):
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise InvalidKeyError(f"cannot load key from {path}: {type(exc).__name__}") from None


def save_server_key(path: str | os.PathLike, overwrite: bool = False) -> tuple[Path, Path, str]:
    """Generate the unwrap server KEM key pair. Writes <path> (0600) and <stem>.pub.json."""
    from . import kem

    path = Path(path)
    kp = kem.generate_keypair()
    _write_private(path, {"type": SERVER_PRIVATE_TYPE, "scheme": kp.scheme,
                          "private_key": base64.b64encode(kp.private_key).decode()}, overwrite)
    pub = path.with_name(path.name.removesuffix(".json") + ".pub.json")
    fp = fingerprint(kp.public_key)
    pub.write_text(json.dumps({"type": SERVER_PUBLIC_TYPE, "scheme": kp.scheme,
                               "public_key": base64.b64encode(kp.public_key).decode(),
                               "fingerprint": fp}, indent=2))
    return path, pub, fp


def load_server_private(path: str | os.PathLike) -> bytes:
    return _read_private(path, SERVER_PRIVATE_TYPE)


def load_server_public(path: str | os.PathLike) -> bytes:
    try:
        d = json.loads(Path(path).read_text())
        if d.get("type") != SERVER_PUBLIC_TYPE:
            raise InvalidKeyError(f"{path} is not a {SERVER_PUBLIC_TYPE} file")
        pub = base64.b64decode(d["public_key"], validate=True)
    except InvalidKeyError:
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise InvalidKeyError(f"cannot load public key from {path}: {type(exc).__name__}") from None
    if "fingerprint" in d and d["fingerprint"] != fingerprint(pub):
        raise InvalidKeyError(f"{path}: fingerprint does not match the public key")
    return pub


def load_device_key(path: str | os.PathLike) -> bytes:
    """Device private signing key, as written by ``edge device-keygen`` (LocalSigner format)."""
    return _read_private(path, "pqchannel-signer-private")


def load_devices(path: str | os.PathLike) -> dict[bytes, bytes]:
    """devices.json: ``{"device_id": "<base64 public signing key>", ...}`` (optionally under "devices")."""
    try:
        d = json.loads(Path(path).read_text())
        table = d.get("devices", d) if isinstance(d, dict) else None
        if not isinstance(table, dict):
            raise ValueError("not a mapping")
        return {k.encode(): base64.b64decode(v, validate=True) for k, v in table.items()}
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise ConfigurationError(f"cannot load devices from {path}: {type(exc).__name__}") from None


def parse_hostport(s: str) -> tuple[str, int]:
    """'host:port', '[v6]:port'."""
    host, sep, port = s.rpartition(":")
    if not sep or not host or not port.isdigit() or not 0 <= int(port) <= 65535:
        raise ConfigurationError(f"expected host:port, got {s!r}")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host, int(port)
