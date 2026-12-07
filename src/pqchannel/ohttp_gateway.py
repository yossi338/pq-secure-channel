"""
PQC-2 gateway: Oblivious HTTP (RFC 9458) with X-Wing HPKE in front of an unchanged backend.

    pqchannel ohttp-serve --keyring gw_keys.json --bundle gw_bundle.bin --upstream http://internal-api:8080

Endpoints
  GET  /.well-known/ohttp-keys   standard application/ohttp-keys (unsigned, for generic OHTTP clients)
  GET  /pqc/v2/keys              PQC-2 signed key bundle (pqchannel clients pin the signer fingerprint)
  POST /pqc/v2/ohttp             message/ohttp-req -> message/ohttp-res

Compared with PQC-1 there is no handshake and no session table: every request is independent,
so clients are safe to use from many threads and the gateway scales horizontally (the replay cache
is the only state; share it, e.g. in Redis, for multi-node deployments).

Every rejection after a request decrypted correctly is returned *inside* the encrypted, authenticated
response, so an attacker on the path cannot forge "please retry" errors.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import re
import threading
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import JSONResponse, Response

from . import sign
from .bhttp import BHTTPError, Response as BResponse
from .bhttp import Request as BRequest
from .errors import ConfigurationError, DecryptionError, InvalidKeyError, InvalidSignatureError
from .ohttp import (MEDIA_BUNDLE, MEDIA_KEYS, MEDIA_REQUEST, MEDIA_RESPONSE, GatewayKeys, UnknownKeyError,
                    decapsulate_request)
from .pqc2 import (CLIENT_AUTH_CONTEXT, H_CLIENT_ID, H_CLIENT_SIG, H_REQUEST_ID, H_TIMESTAMP, PQ_HEADERS, PROFILE,
                   client_auth_message)
from .server import (DEFAULT_MAX_MESSAGE_BYTES, DEFAULT_METHODS, ForwardingHandler, RateLimiter, _read_limited,
                     client_ip, parse_trusted_proxies,
                     _TooLarge, normalize_path)

log = logging.getLogger("pqchannel.ohttp_gateway")
REQUEST_ID_RE = re.compile(r"^[0-9a-f]{32}$")
CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class ReplayCache:
    """Remembers request encapsulations and request ids for ``ttl`` seconds. Fails closed when full."""

    def __init__(self, ttl: float = 120.0, max_entries: int = 1_000_000):
        self.ttl, self.max_entries = ttl, max_entries
        self._d: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def add(self, key: str) -> str:
        """Returns "ok", "seen" or "full"."""
        now = time.monotonic()
        with self._lock:
            while self._d:
                k, t = next(iter(self._d.items()))
                if now - t > self.ttl:
                    self._d.popitem(last=False)
                else:
                    break
            if key in self._d:
                return "seen"
            if len(self._d) >= self.max_entries:
                return "full"
            self._d[key] = now
            return "ok"


class ClientRegistry:
    """Allowed clients: id -> (encoded pqchannel signature public key, allowed path prefixes)."""

    def __init__(self, clients: dict[str, tuple[bytes, tuple[str, ...]]] | None = None):
        self.clients = dict(clients or {})

    @classmethod
    def load(cls, path: str | Path) -> "ClientRegistry":
        try:
            d = json.loads(Path(path).read_text())
            out = {}
            for cid, entry in d["clients"].items():
                if not CLIENT_ID_RE.match(cid):
                    raise ConfigurationError(f"invalid client id {cid!r}")
                pk = base64.b64decode(entry["public_key"], validate=True)
                out[cid] = (pk, tuple(entry.get("allow_prefixes") or ["/"]))
            return cls(out)
        except ConfigurationError:
            raise
        except (OSError, ValueError, KeyError, TypeError, binascii.Error) as exc:
            raise ConfigurationError(f"cannot load client registry {path}: {type(exc).__name__}") from None

    def add(self, client_id: str, public_key: bytes, allow_prefixes=("/",)) -> None:
        self.clients[client_id] = (bytes(public_key), tuple(allow_prefixes))


def _problem(status: int, type_: str, title: str) -> JSONResponse:
    return JSONResponse(status_code=status, media_type="application/problem+json",
                        content={"type": type_, "title": title})


def _inner_error(status: int, code: str) -> BResponse:
    return BResponse(status, [("content-type", "text/plain"), ("pq-error", code)], code.encode())


H_RECEIPT = "pq-receipt"                # "<seq>:sha256:<record hash>"
H_RECEIPT_RECORD = "pq-receipt-record"  # base64url (unpadded) of the canonical signed record


async def _issue_receipt(receipts, client_id: str | None, rid: str, req: BRequest,
                         status: int) -> list[tuple[str, str]] | None:
    """Issue a receipt off the event loop; return the receipt response headers, or None on failure."""
    import asyncio

    from .receipts import request_content, safe_meta_value

    try:
        r = await asyncio.to_thread(receipts.issue, client_id or "-", rid,
                                    request_content(req.method, req.path, req.content),
                                    {"status": str(status), "path": safe_meta_value(req.path)})
        return [(H_RECEIPT, r.header_value()), (H_RECEIPT_RECORD, r.to_b64url())]
    except Exception as exc:  # never leak details (paths, keys, content) to the client or the log
        log.error("receipt could NOT be issued for request %s: %s", rid, type(exc).__name__)
        return None


def create_ohttp_router(
    keys: GatewayKeys,
    handler: ForwardingHandler,
    *,
    clients: ClientRegistry | None = None,
    require_client_auth: bool | None = None,
    window: int = 60,
    replay: ReplayCache | None = None,
    anon_replay: ReplayCache | None = None,
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
    limiter: RateLimiter | None = None,
    prefix: str = "/pqc/v2",
    receipts=None,
    receipt_fail_open: bool = False,
    trusted_proxies=(),
) -> APIRouter:
    """``receipts``: optional ``pqchannel.receipts.ReceiptLog``. When set, every request that reached the
    upstream and got a response is receipted and the inner response carries ``pq-receipt: <seq>:sha256:<hex>``
    (see docs/RECEIPTS.md). ``None`` (default) leaves the gateway behaviour unchanged.

    ``require_client_auth``: default (``None``) is True when a non-empty client registry is given:
    per-client path limits only mean something if unsigned requests cannot bypass them. Pass False
    explicitly to also accept anonymous requests (they get the gateway-wide path limits only).
    ``replay`` / ``anon_replay``: replay caches for authenticated and for anonymous requests. Entries
    are added only after the timestamp, request id and client signature have been checked, and the two
    are separate, so anonymous traffic cannot fill the cache that authenticated clients depend on.
    ``trusted_proxies``: CIDRs of reverse proxies whose ``X-Forwarded-For`` is believed for the client
    address (rate limit, logs). Default: none, the direct peer is used."""
    if require_client_auth is None:
        require_client_auth = bool(clients and clients.clients)
    if require_client_auth and not (clients and clients.clients):
        raise ConfigurationError("require_client_auth needs a non-empty client registry")
    clients = clients or ClientRegistry()
    replay = replay or ReplayCache(ttl=2 * window + 5)
    anon_replay = anon_replay or ReplayCache(ttl=2 * window + 5)
    proxies = parse_trusted_proxies(trusted_proxies)
    limiter = limiter or RateLimiter(200.0, 400)
    router = APIRouter()

    @router.get("/.well-known/ohttp-keys")
    async def well_known_keys():
        return Response(keys.key_list(), media_type=MEDIA_KEYS, headers={"cache-control": "max-age=3600"})

    @router.get(f"{prefix}/keys")
    async def signed_keys():
        b = keys.bundle()
        if not b:
            return _problem(503, "about:blank", "no signed key bundle configured")
        return Response(b, media_type=MEDIA_BUNDLE, headers={"cache-control": "max-age=3600"})

    def authenticate(req: BRequest, enc: bytes) -> tuple[str | None, BResponse | None]:
        sig_hdr = req.headers[-1] if req.headers and req.headers[-1][0] == H_CLIENT_SIG else None
        if any(k == H_CLIENT_SIG for k, _ in req.headers[:-1]):
            return None, _inner_error(400, "client_sig_not_last")
        if sig_hdr is None:
            if require_client_auth:
                return None, _inner_error(401, "client_auth_required")
            return None, None
        cid = req.header(H_CLIENT_ID)
        entry = clients.clients.get(cid or "")
        if entry is None:
            return None, _inner_error(401, "client_auth_failed")
        unsigned = BRequest(req.method, req.scheme, req.authority, req.path, req.headers[:-1], req.content,
                            req.trailers)
        try:
            sig = base64.b64decode(sig_hdr[1], validate=True)
            sign.verify(entry[0], client_auth_message(enc, unsigned), sig, CLIENT_AUTH_CONTEXT)
        except (InvalidSignatureError, InvalidKeyError, ValueError, binascii.Error):
            log.warning("client authentication FAILED for %r", cid)
            return None, _inner_error(401, "client_auth_failed")
        return cid, None

    @router.post(f"{prefix}/ohttp")
    async def ohttp(request: Request):
        peer = client_ip(request, proxies)
        if not limiter.allow(peer):
            return _problem(429, "about:blank", "rate limited")
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != MEDIA_REQUEST:
            return _problem(415, "about:blank", f"expected {MEDIA_REQUEST}")
        try:
            body = await _read_limited(request, max_message_bytes + 8192)
        except _TooLarge:
            return _problem(413, "about:blank", "request too large")
        try:
            plain, rctx, gk = decapsulate_request(keys.by_id, body)
        except UnknownKeyError:
            return _problem(422, "https://iana.org/assignments/http-problem-types#ohttp-key", "key configuration mismatch")
        except (DecryptionError, InvalidKeyError):
            return _problem(400, "about:blank", "decryption failed")

        def reply(resp: BResponse) -> Response:
            return Response(rctx.encapsulate(resp.encode()), media_type=MEDIA_RESPONSE)

        try:
            req = BRequest.decode(plain)
        except BHTTPError:
            return reply(_inner_error(400, "bad_request"))
        try:
            ts = int(req.header(H_TIMESTAMP) or "x")
        except ValueError:
            return reply(_inner_error(400, "missing_timestamp"))
        if abs(time.time() - ts) > window:
            return reply(_inner_error(400, "stale_request"))
        rid = req.header(H_REQUEST_ID) or ""
        if not REQUEST_ID_RE.match(rid):
            return reply(_inner_error(400, "missing_request_id"))

        client_id, err = authenticate(req, rctx.enc)
        if err is not None:
            return reply(err)
        # Replay state is written only now, after timestamp, request id and signature checks, and
        # anonymous requests use their own cache: whoever merely knows the gateway key cannot fill
        # the cache that authenticated clients need (it fails closed when full).
        cache = replay if client_id is not None else anon_replay
        state = cache.add("enc:" + hashlib.sha256(rctx.enc).hexdigest())
        if state != "ok":
            log.warning("REPLAY BLOCKED (identical encapsulated request) from %s", peer)
            return reply(_inner_error(409 if state == "seen" else 503, "replay_detected" if state == "seen" else "busy"))
        state = cache.add(f"rid:{client_id or '-'}:{rid}")
        if state != "ok":
            log.warning("DUPLICATE request id from %s (client %s) - not executed again", peer, client_id)
            return reply(_inner_error(409 if state == "seen" else 503,
                                      "duplicate_request" if state == "seen" else "busy"))
        if client_id is not None:
            prefixes = clients.clients[client_id][1]
            if normalize_path(req.path, prefixes) is None:
                return reply(_inner_error(403, "client_not_authorized_for_path"))

        inner = {"method": req.method, "path": req.path,
                 "headers": [[k, v] for k, v in req.headers if k not in PQ_HEADERS],
                 "body": base64.b64encode(req.content).decode()}
        extra = [("x-pqc-channel", PROFILE)] + ([("x-pqc-client-id", client_id)] if client_id else [])
        try:
            out = await handler(inner, peer, extra_headers=extra)
        except Exception:  # never leak upstream details
            log.exception("upstream handler failed")
            return reply(_inner_error(502, "upstream_error"))
        hdrs = [(k.lower(), v) for k, v in out.get("headers") or []]
        content = base64.b64decode(out["body"]) if out.get("body") else b""
        if receipts is not None:
            hdrs = [(k, v) for k, v in hdrs if k not in (H_RECEIPT, H_RECEIPT_RECORD)]  # only the gateway sets them
            receipt_hdrs = await _issue_receipt(receipts, client_id, rid, req, int(out["status"]))
            if receipt_hdrs is not None:
                hdrs += receipt_hdrs
            elif not receipt_fail_open:
                # The upstream call DID happen; we just cannot prove it, so do not report success.
                # Say so explicitly: a client that read a bare 503 as "not done" could send the
                # request again under a new request id and repeat a non-idempotent action.
                err = _inner_error(503, "receipt_unavailable")
                err.headers.append(("pq-upstream-status", str(int(out["status"]))))
                return reply(err)
        return reply(BResponse(int(out["status"]), hdrs, content))

    return router


def create_ohttp_gateway_app(
    keys: GatewayKeys,
    upstream_url: str | None = None,
    upstream_app=None,
    *,
    clients: ClientRegistry | None = None,
    require_client_auth: bool | None = None,
    allowed_prefixes: tuple[str, ...] = ("/",),
    allowed_methods=DEFAULT_METHODS,
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
    window: int = 60,
    rate: float = 200.0,
    receipts=None,
    receipt_fail_open: bool = False,
    trusted_proxies=(),
) -> FastAPI:
    handler = ForwardingHandler(upstream_url=upstream_url, upstream_app=upstream_app,
                                allowed_prefixes=allowed_prefixes, allowed_methods=allowed_methods,
                                max_response_bytes=max_message_bytes)

    @asynccontextmanager
    async def lifespan(_app):
        yield
        await handler.aclose()

    app = FastAPI(title="PQC-2 OHTTP Gateway", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.include_router(create_ohttp_router(keys, handler, clients=clients, require_client_auth=require_client_auth,
                                           window=window, max_message_bytes=max_message_bytes,
                                           limiter=RateLimiter(rate, int(rate * 2)),
                                           receipts=receipts, receipt_fail_open=receipt_fail_open,
                                           trusted_proxies=trusted_proxies))

    @app.get("/healthz")
    async def healthz():
        return {"ok": True, "protocol": PROFILE, "keys": len(keys.by_id)}

    return app
