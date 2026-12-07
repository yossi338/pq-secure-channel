"""
Server side: a FastAPI router that terminates the PQC-1 channel, plus a ready
"PQ gateway" application that forwards decrypted requests to an upstream
backend (a URL, or an in-process ASGI app) and encrypts the response back.

Two ways to use it:

1. Gateway / sidecar in front of an existing service (no code changes):
       pqchannel serve --identity server_identity.json --upstream http://internal-api:8080

2. Embedded in your own FastAPI app:
       app.include_router(create_pqc_router(identity, handler=my_handler))

Security controls (v0.2): request size limits, strict envelope validation, session lookup before
any decoding, client_random replay cache, per-IP handshake rate limit, no eviction of live
sessions under load, absolute session lifetime, generic error messages, and in the gateway an
upstream path/method allowlist, path normalisation, a forwarded-header policy and no shared cookies.
"""
from __future__ import annotations

import asyncio
import ipaddress
import http.cookiejar
import json
import logging
import posixpath
import re
import threading
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from typing import Awaitable, Callable
from urllib.parse import unquote, urlsplit

import httpx
from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import JSONResponse

from .crypto import IdentityKey, b64d, b64e
from .errors import HandshakeError, IntegrityError, PQCError, ReplayError
from .protocol import Session, server_respond

log = logging.getLogger("pqchannel.server")

# handler(inner_request, peer_ip) -> inner_response
InnerHandler = Callable[[dict, str], Awaitable[dict]]

MAX_HANDSHAKE_BYTES = 16 * 1024
DEFAULT_MAX_MESSAGE_BYTES = 10 * 1024 * 1024
SESSION_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_SEQ = 2**63 - 1
CLIENT_HELLO_KEYS = {"v", "suite", "client_random", "x25519", "mlkem768_ek"}

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te",
    "trailers", "transfer-encoding", "upgrade", "host", "content-length",
}
# Headers a client must never be able to spoof towards the upstream.
SPOOFABLE = {"forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip",
             "x-pqc-session", "x-pqc-peer", "x-pqc-channel", "x-pqc-client-id"}
DEFAULT_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})


class _TooLarge(Exception):
    pass


async def _read_limited(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > limit:
                raise _TooLarge
        except ValueError:
            raise _TooLarge from None
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > limit:
            raise _TooLarge
    return bytes(buf)


def parse_trusted_proxies(proxies) -> tuple:
    """CIDRs / addresses of reverse proxies whose ``X-Forwarded-For`` may be believed."""
    return tuple(ipaddress.ip_network(p, strict=False) for p in (proxies or ()))


def client_ip(request: Request, trusted_proxies: tuple = ()) -> str:
    """Address to rate-limit and log. The direct peer, unless it is a trusted proxy: then the
    right-most ``X-Forwarded-For`` entry that is not itself a trusted proxy (entries further left were
    written by the client and can be forged). Without ``trusted_proxies`` the header is ignored."""
    peer = request.client.host if request.client else "unknown"
    if not trusted_proxies:
        return peer

    def trusted(addr: str) -> bool:
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        return any(ip in net for net in trusted_proxies)

    if not trusted(peer):
        return peer
    hops = [h.strip() for v in request.headers.getlist("x-forwarded-for") for h in v.split(",")]
    for hop in reversed(hops):
        if not trusted(hop):
            try:
                return str(ipaddress.ip_address(hop))
            except ValueError:
                return peer        # garbage from the proxy chain: fall back to the proxy itself
    return peer


class RateLimiter:
    """Token bucket per key (client IP). Used for the expensive handshake endpoint."""

    def __init__(self, rate_per_sec: float = 20.0, burst: int = 40, max_keys: int = 50_000):
        self.rate, self.burst, self.max_keys = rate_per_sec, burst, max_keys
        self._b: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        if self.rate <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            tokens, last = self._b.pop(key, (float(self.burst), now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            ok = tokens >= 1
            self._b[key] = (tokens - 1 if ok else tokens, now)
            while len(self._b) > self.max_keys:
                self._b.popitem(last=False)
            return ok


class SessionStore:
    """In-memory session table. Replace with a shared store (e.g. Redis) for multi-node deployments."""

    def __init__(self, ttl_seconds: int = 900, max_sessions: int = 10_000, max_records: int = 100_000,
                 max_lifetime_seconds: int = 8 * 3600, replay_cache_size: int = 100_000):
        self.ttl = ttl_seconds
        self.max_sessions = max_sessions
        self.max_records = max_records
        self.max_lifetime = max_lifetime_seconds
        self._sessions: dict[str, Session] = {}
        self._seen_randoms: OrderedDict[str, float] = OrderedDict()
        self._replay_cache_size = replay_cache_size
        self._lock = threading.Lock()

    def _expired(self, s: Session, now: float) -> bool:
        return (now - s.last_used > self.ttl or now - s.created_at > self.max_lifetime
                or s.last_recv_seq >= self.max_records)

    def seen_client_random(self, client_random: str) -> bool:
        """Remember ClientHello randoms for one session lifetime; True if already seen (replayed hello)."""
        now = time.time()
        with self._lock:
            while self._seen_randoms:
                k, t = next(iter(self._seen_randoms.items()))
                if now - t > self.max_lifetime or len(self._seen_randoms) > self._replay_cache_size:
                    self._seen_randoms.popitem(last=False)
                else:
                    break
            if client_random in self._seen_randoms:
                return True
            self._seen_randoms[client_random] = now
            return False

    def put(self, s: Session) -> bool:
        """Store a session. Returns False when full of LIVE sessions (we never evict active clients)."""
        now = time.time()
        with self._lock:
            if len(self._sessions) >= self.max_sessions:
                for sid in [k for k, v in self._sessions.items() if self._expired(v, now)]:
                    del self._sessions[sid]
            if len(self._sessions) >= self.max_sessions:
                return False
            self._sessions[s.session_id] = s
            return True

    def get(self, sid: str) -> Session | None:
        with self._lock:
            s = self._sessions.get(sid)
            if s is not None and self._expired(s, time.time()):
                del self._sessions[sid]
                return None
            return s

    def __len__(self) -> int:
        return len(self._sessions)


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": code, "message": message})


def create_pqc_router(
    identity: IdentityKey,
    handler: InnerHandler,
    store: SessionStore | None = None,
    prefix: str = "/pqc/v1",
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
    handshake_limiter: RateLimiter | None = None,
    trusted_proxies=(),
) -> APIRouter:
    """``trusted_proxies``: CIDRs of reverse proxies in front of the gateway; only then is
    ``X-Forwarded-For`` used for the client address (rate limits, logs). Default: none."""
    proxies = parse_trusted_proxies(trusted_proxies)
    store = store if store is not None else SessionStore()
    limiter = handshake_limiter if handshake_limiter is not None else RateLimiter()
    router = APIRouter(prefix=prefix)
    public = identity.public().to_dict()

    @router.get("/identity")
    async def get_identity():
        # Informational only. Clients must get the fingerprint OUT-OF-BAND.
        return {"protocol": "PQC-1", "identity": public}

    @router.post("/handshake")
    async def handshake(request: Request):
        peer = client_ip(request, proxies)
        if not limiter.allow(peer):
            return _error(429, "rate_limited", "too many handshakes")
        try:
            ch = json.loads(await _read_limited(request, MAX_HANDSHAKE_BYTES))
        except _TooLarge:
            return _error(413, "too_large", "handshake too large")
        except ValueError:
            return _error(400, "handshake_failed", "malformed handshake")
        if not isinstance(ch, dict) or set(ch) != CLIENT_HELLO_KEYS or not all(isinstance(v, str) for v in ch.values()):
            return _error(400, "handshake_failed", "malformed handshake")
        if store.seen_client_random(ch["client_random"]):
            log.warning("replayed ClientHello from %s rejected", peer)
            return _error(400, "handshake_failed", "handshake rejected")
        try:
            sh, session = server_respond(identity, ch)
        except HandshakeError as exc:
            log.warning("handshake from %s rejected: %s", peer, exc)
            return _error(400, "handshake_failed", "handshake rejected")
        if not store.put(session):
            log.error("session table full (%d live sessions) - rejecting new handshake", len(store))
            return _error(503, "busy", "server busy, retry later")
        log.info("session %s established for %s (hybrid X25519+ML-KEM-768)", session.session_id[:8], peer)
        return sh

    @router.post("/msg")
    async def message(request: Request):
        peer = client_ip(request, proxies)
        try:
            env = json.loads(await _read_limited(request, max_message_bytes))
        except _TooLarge:
            return _error(413, "too_large", "message too large")
        except ValueError:
            return _error(400, "bad_envelope", "malformed envelope")
        if not isinstance(env, dict):
            return _error(400, "bad_envelope", "malformed envelope")
        sid, seq, ct_b64 = env.get("session_id"), env.get("seq"), env.get("ct")
        if not (isinstance(sid, str) and SESSION_ID_RE.match(sid) and type(seq) is int
                and 0 < seq <= MAX_SEQ and isinstance(ct_b64, str)):
            return _error(400, "bad_envelope", "malformed envelope")

        session = store.get(sid)  # look the session up BEFORE decoding anything
        if session is None:
            return _error(401, "unknown_session", "session unknown or expired")
        try:
            inner_req = json.loads(session.open_in_order(seq, b64d(ct_b64)))
            if not isinstance(inner_req, dict):
                raise ValueError
        except ReplayError:
            log.warning("REPLAY BLOCKED on session %s from %s (seq=%d)", sid[:8], peer, seq)
            return _error(409, "replay_detected", "record rejected")
        except IntegrityError:
            log.warning("TAMPERING DETECTED on session %s from %s", sid[:8], peer)
            return _error(400, "integrity_failure", "record authentication failed")
        except (ValueError, PQCError):
            return _error(400, "bad_payload", "malformed payload")

        try:
            inner_resp = await handler(inner_req, peer)
        except Exception:  # never leak details of upstream failures
            log.exception("upstream handler failed")
            inner_resp = {"status": 502, "headers": [], "body": b64e(b"upstream error")}

        out = session.seal_with_seq(seq, json.dumps(inner_resp).encode())
        return {"session_id": sid, "seq": seq, "ct": b64e(out)}

    router.store = store  # type: ignore[attr-defined]
    return router


class _NoCookies(http.cookiejar.DefaultCookiePolicy):
    """The gateway serves many users: it must never store or replay upstream cookies."""

    def set_ok(self, cookie, request):
        return False

    def return_ok(self, cookie, request):
        return False


def normalize_path(raw: str, allowed_prefixes: tuple[str, ...]) -> str | None:
    """Return a safe upstream path (+query) or None if it must be refused."""
    if not isinstance(raw, str) or not raw.startswith("/") or "\\" in raw or any(c in raw for c in "\r\n\x00"):
        return None
    parts = urlsplit(raw)
    if parts.scheme or parts.netloc or raw.startswith("//"):
        return None
    decoded = unquote(parts.path)
    if ".." in decoded.split("/"):
        return None
    norm = posixpath.normpath(parts.path)
    norm = "/" if norm in (".", "") else norm
    if parts.path.endswith("/") and norm != "/":
        norm += "/"
    if not any(norm == p.rstrip("/") or norm.startswith(p.rstrip("/") + "/") or p == "/" for p in allowed_prefixes):
        return None
    return norm + (f"?{parts.query}" if parts.query else "")


class ForwardingHandler:
    """Forwards decrypted inner requests to the upstream, with a strict request policy."""

    def __init__(self, upstream_url: str | None = None, upstream_app=None, timeout: float = 30.0,
                 allowed_prefixes: tuple[str, ...] = ("/",), allowed_methods=DEFAULT_METHODS,
                 max_response_bytes: int = DEFAULT_MAX_MESSAGE_BYTES):
        if upstream_app is None and not upstream_url:
            raise ValueError("upstream_url or upstream_app is required")
        self.upstream_url, self.upstream_app, self.timeout = upstream_url, upstream_app, timeout
        self.allowed_prefixes = tuple(allowed_prefixes) or ("/",)
        self.allowed_methods = frozenset(m.upper() for m in allowed_methods)
        self.max_response_bytes = max_response_bytes
        self._clients: dict[int, httpx.AsyncClient] = {}

    def _client(self) -> httpx.AsyncClient:
        loop_id = id(asyncio.get_running_loop())  # one client per event loop
        c = self._clients.get(loop_id)
        if c is None or c.is_closed:
            kw = dict(timeout=self.timeout, follow_redirects=False,
                      cookies=http.cookiejar.CookieJar(policy=_NoCookies()))
            if self.upstream_app is not None:
                c = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.upstream_app),
                                      base_url="http://upstream", **kw)
            else:
                c = httpx.AsyncClient(base_url=self.upstream_url.rstrip("/"), **kw)
            self._clients[loop_id] = c
        return c

    async def aclose(self) -> None:
        for c in list(self._clients.values()):
            await c.aclose()
        self._clients.clear()

    @staticmethod
    def _resp(status: int, msg: str) -> dict:
        return {"status": status, "headers": [["content-type", "text/plain"]], "body": b64e(msg.encode())}

    async def __call__(self, inner: dict, peer: str = "unknown", extra_headers=None) -> dict:
        method = inner.get("method", "GET")
        if not isinstance(method, str) or method.upper() not in self.allowed_methods:
            return self._resp(405, "method not allowed by gateway policy")
        target = normalize_path(inner.get("path", "/"), self.allowed_prefixes)
        if target is None:
            return self._resp(403, "path not allowed by gateway policy")
        raw_headers = inner.get("headers") or {}
        items = raw_headers.items() if isinstance(raw_headers, dict) else raw_headers
        headers = []
        for item in items:
            if not (isinstance(item, (list, tuple)) and len(item) == 2 and all(isinstance(x, str) for x in item)):
                return self._resp(400, "bad headers")
            k, v = item
            if k.lower() in HOP_BY_HOP or k.lower() in SPOOFABLE:
                continue
            headers.append((k, v))
        headers += [("x-forwarded-for", peer)] + list(extra_headers or [("x-pqc-channel", "PQC-1")])
        body = b64d(inner["body"]) if inner.get("body") else b""
        async with self._client().stream(method.upper(), target, headers=headers, content=body) as r:
            content = bytearray()
            async for chunk in r.aiter_raw():
                content += chunk
                if len(content) > self.max_response_bytes:
                    return self._resp(502, "upstream response too large")
            resp_headers = [[k, v] for k, v in r.headers.multi_items()
                            if k.lower() not in HOP_BY_HOP and k.lower() != "set-cookie2"]
            return {"status": r.status_code, "headers": resp_headers, "body": b64e(bytes(content))}


def make_forwarding_handler(upstream_url: str | None = None, upstream_app=None, **kw) -> ForwardingHandler:
    return ForwardingHandler(upstream_url=upstream_url, upstream_app=upstream_app, **kw)


def create_gateway_app(
    identity: IdentityKey,
    upstream_url: str | None = None,
    upstream_app=None,
    session_ttl: int = 900,
    allowed_prefixes: tuple[str, ...] = ("/",),
    allowed_methods=DEFAULT_METHODS,
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
    handshake_rate: float = 20.0,
    handshake_burst: int = 40,
    max_sessions: int = 10_000,
    trusted_proxies=(),
) -> FastAPI:
    handler = ForwardingHandler(upstream_url=upstream_url, upstream_app=upstream_app,
                                allowed_prefixes=allowed_prefixes, allowed_methods=allowed_methods,
                                max_response_bytes=max_message_bytes)

    @asynccontextmanager
    async def lifespan(_app):
        yield
        await handler.aclose()

    app = FastAPI(title="PQC-1 Gateway", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    router = create_pqc_router(
        identity, handler, store=SessionStore(ttl_seconds=session_ttl, max_sessions=max_sessions),
        max_message_bytes=max_message_bytes, handshake_limiter=RateLimiter(handshake_rate, handshake_burst),
        trusted_proxies=trusted_proxies)
    app.include_router(router)

    @app.get("/healthz")
    async def healthz():
        return {"ok": True, "protocol": "PQC-1", "fingerprint": identity.public().fingerprint()}

    return app
