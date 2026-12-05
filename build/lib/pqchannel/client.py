"""
Client SDK for the PQC-1 secure channel.

    from pqchannel import PQClient

    with PQClient("https://api.example.com", server_fingerprint="9f0d2a...") as c:
        r = c.get("/api/accounts/1001")
        print(r.status_code, r.json())

Every request is encrypted end-to-end (client -> PQ gateway) with keys from a hybrid
post-quantum handshake. The TLS connection underneath is only a transport.

Thread safety: a PQClient may be shared between threads, but requests on one client are
serialised (one in flight at a time) because records must arrive in order. For parallelism,
use several PQClient instances (each has its own session).
"""
from __future__ import annotations

import json as _json
import threading
from dataclasses import dataclass

import httpx

from .crypto import b64d, b64e
from .errors import HandshakeError, IntegrityError, PQCError, SessionExpiredError
from .protocol import ClientHandshake, Session

# Methods that are safe to re-send automatically after an (unauthenticated) "unknown session" reply.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


@dataclass
class PQResponse:
    status_code: int
    headers: httpx.Headers
    content: bytes

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self):
        return _json.loads(self.content)


class PQClient:
    def __init__(
        self,
        base_url: str,
        server_fingerprint: str,
        *,
        verify: bool | str = True,
        timeout: float = 30.0,
        prefix: str = "/pqc/v1",
        http_client: httpx.Client | None = None,
    ):
        """
        base_url            HTTPS address of the PQ gateway.
        server_fingerprint  The server identity fingerprint, obtained out-of-band.
        verify              Outer TLS verification (True / path to a CA bundle). TLS stays as an
                            outer layer, but the channel's security does NOT depend on it.
        """
        self.base_url = base_url.rstrip("/")
        self.fingerprint = server_fingerprint
        self.prefix = prefix
        self._http = http_client or httpx.Client(base_url=self.base_url, verify=verify, timeout=timeout)
        self._session: Session | None = None
        self._lock = threading.RLock()

    # -- lifecycle ---------------------------------------------------------- #
    def connect(self) -> Session:
        with self._lock:
            hs = ClientHandshake(self.fingerprint)
            r = self._http.post(f"{self.prefix}/handshake", json=hs.client_hello())
            if r.status_code != 200:
                raise HandshakeError(f"server rejected handshake: HTTP {r.status_code} {r.text[:200]}")
            try:
                sh = r.json()
            except ValueError:
                raise HandshakeError("malformed ServerHello (not JSON)") from None
            if not isinstance(sh, dict):
                raise HandshakeError("malformed ServerHello")
            self._session = hs.process_server_hello(sh)
            return self._session

    @property
    def session(self) -> Session | None:
        return self._session

    def close(self) -> None:
        self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- requests ----------------------------------------------------------- #
    def request(self, method: str, path: str, *, json=None, data: bytes | str | None = None,
                headers: dict | None = None) -> PQResponse:
        method = method.upper()
        headers = dict(headers or {})
        if json is not None:
            body = _json.dumps(json, ensure_ascii=False).encode()
            headers.setdefault("content-type", "application/json")
        elif isinstance(data, str):
            body = data.encode()
        else:
            body = data or b""
        inner = {"method": method, "path": path, "headers": [[k, str(v)] for k, v in headers.items()],
                 "body": b64e(body)}
        payload = _json.dumps(inner).encode()

        with self._lock:  # one request in flight per client: records must arrive in order
            for attempt in (1, 2):
                session = self._session or self.connect()
                seq, ct = session.seal_next(payload)
                r = self._http.post(f"{self.prefix}/msg",
                                    json={"session_id": session.session_id, "seq": seq, "ct": b64e(ct)})
                if r.status_code == 401:
                    # NOTE: error replies are not authenticated. An attacker can forge this reply after
                    # the server already executed the request, so only safe methods are re-sent.
                    self._session = None
                    if attempt == 1 and method in SAFE_METHODS:
                        continue
                    raise SessionExpiredError(
                        f"session expired; {method} request was NOT retried automatically "
                        "(it may or may not have been executed)")
                break

            if r.status_code != 200:
                raise PQCError(f"secure channel error: HTTP {r.status_code} {r.text[:300]}")
            try:
                env = r.json()
                if env.get("session_id") != session.session_id or env.get("seq") != seq:
                    raise PQCError("response does not match request (session/seq mismatch)")
                inner_resp = _json.loads(session.open_exact(seq, b64d(env["ct"])))  # raises IntegrityError
                status = int(inner_resp["status"])
                raw_headers = inner_resp.get("headers") or []
                hdrs = httpx.Headers(list(raw_headers.items()) if isinstance(raw_headers, dict)
                                     else [tuple(h) for h in raw_headers])
                content = b64d(inner_resp["body"]) if inner_resp.get("body") else b""
            except (IntegrityError, PQCError):
                raise
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                raise PQCError(f"malformed response from server: {type(exc).__name__}") from None
        return PQResponse(status, hdrs, content)

    def get(self, path: str, **kw) -> PQResponse:
        return self.request("GET", path, **kw)

    def post(self, path: str, **kw) -> PQResponse:
        return self.request("POST", path, **kw)

    def put(self, path: str, **kw) -> PQResponse:
        return self.request("PUT", path, **kw)

    def patch(self, path: str, **kw) -> PQResponse:
        return self.request("PATCH", path, **kw)

    def delete(self, path: str, **kw) -> PQResponse:
        return self.request("DELETE", path, **kw)
