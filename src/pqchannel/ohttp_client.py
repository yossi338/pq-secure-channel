"""
Client SDK for PQC-2 (Oblivious HTTP + X-Wing HPKE).

    from pqchannel import OHTTPClient

    with OHTTPClient("https://api.example.com", signer_fingerprint="9f0d2a...") as c:
        r = c.get("/api/accounts/1001")
        print(r.status_code, r.json())

With client authentication (the gateway knows this client's public key):

    OHTTPClient(url, fp, client_id="billing-svc", client_key=open("billing.key", "rb").read())

* Every request is encrypted to the gateway's HPKE key (X-Wing = X25519 + ML-KEM-768); TLS below is
  only transport. The response is encrypted with a key derived from the same HPKE context.
* The gateway's keys come in a bundle signed with a hybrid Ed25519 + ML-DSA-65 key whose fingerprint
  you pin. A wrong or forged bundle raises InvalidSignatureError before any data is sent.
* Thread-safe: no session state, so one client can be shared by many threads.
* Retries are safe for every method: a retry reuses the request id, and the gateway refuses to run
  the same id twice (you get DuplicateRequestError instead of a double POST).
"""
from __future__ import annotations

import base64
import json as _json
import os
import threading
import time
from urllib.parse import urlsplit

import httpx

from . import sign
from .bhttp import BHTTPError, Request as BRequest, Response as BResponse
from .client import PQResponse
from .errors import DecryptionError, InvalidKeyError, PQCError, ReplayError
from .ohttp import MEDIA_REQUEST, KeyBundle, KeyConfig, PendingRequest
from .pqc2 import CLIENT_AUTH_CONTEXT, H_CLIENT_ID, H_CLIENT_SIG, H_REQUEST_ID, H_TIMESTAMP, client_auth_message


class ReceiptUnavailableError(PQCError):
    """The gateway forwarded the request (it WAS executed upstream) but could not issue a receipt.
    Do not resend it as a new request: for non-idempotent methods that would repeat the action.
    ``upstream_status``: the upstream's HTTP status, if the gateway reported it."""

    def __init__(self, upstream_status: int | None):
        self.upstream_status = upstream_status
        super().__init__("request was executed upstream"
                         + (f" (HTTP {upstream_status})" if upstream_status is not None else "")
                         + " but the gateway could not issue a receipt; do not resend it")


class DuplicateRequestError(ReplayError):
    """The gateway already received a request with this id. It was NOT executed a second time,
    but the first attempt may have been executed."""


class OHTTPClient:
    def __init__(
        self,
        base_url: str,
        signer_fingerprint: str,
        *,
        client_id: str | None = None,
        client_key: bytes | None = None,
        verify: bool | str = True,
        timeout: float = 30.0,
        prefix: str = "/pqc/v2",
        http_client: httpx.Client | None = None,
    ):
        if (client_id is None) != (client_key is None):
            raise InvalidKeyError("client_id and client_key must be given together")
        if client_key is not None:
            sign.public_key_from_private(client_key)  # validate early
        self.base_url = base_url.rstrip("/")
        self.fingerprint = signer_fingerprint
        self.prefix = prefix
        self.client_id, self._client_key = client_id, client_key
        self._authority = urlsplit(self.base_url).netloc or "gateway"
        self._http = http_client or httpx.Client(base_url=self.base_url, verify=verify, timeout=timeout)
        self._lock = threading.Lock()
        self._configs: list[KeyConfig] | None = None
        self._expires = 0.0

    # -- keys --------------------------------------------------------------- #
    def key_configs(self, refresh: bool = False) -> list[KeyConfig]:
        with self._lock:
            if refresh or self._configs is None or time.time() > self._expires:
                r = self._http.get(f"{self.prefix}/keys")
                if r.status_code != 200:
                    raise PQCError(f"cannot fetch gateway key bundle: HTTP {r.status_code}")
                bundle = KeyBundle.decode(r.content)
                self._configs = bundle.verify(self.fingerprint)  # pin + signature + validity
                self._expires = bundle.expires_at
            return self._configs

    def close(self) -> None:
        self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- requests ----------------------------------------------------------- #
    def _build(self, pending: PendingRequest, method: str, path: str, headers: list, body: bytes, rid: str) -> bytes:
        hdrs = list(headers) + [(H_TIMESTAMP, str(int(time.time()))), (H_REQUEST_ID, rid)]
        if self.client_id is not None:
            hdrs.append((H_CLIENT_ID, self.client_id))
        req = BRequest(method, "https", self._authority, path, hdrs, body)
        if self._client_key is not None:
            sig = sign.sign(self._client_key, client_auth_message(pending.enc, req), CLIENT_AUTH_CONTEXT)
            req.headers.append((H_CLIENT_SIG, base64.b64encode(sig).decode()))
        return req.encode()

    def request(self, method: str, path: str, *, json=None, data: bytes | str | None = None,
                headers: dict | None = None) -> PQResponse:
        method = method.upper()
        hdrs = {k.lower(): str(v) for k, v in (headers or {}).items()}
        if json is not None:
            body = _json.dumps(json, ensure_ascii=False).encode()
            hdrs.setdefault("content-type", "application/json")
        elif isinstance(data, str):
            body = data.encode()
        else:
            body = data or b""
        if any(k.startswith("pq-") for k in hdrs):
            raise PQCError("header names starting with 'pq-' are reserved")
        rid = os.urandom(16).hex()  # reused on retry -> the gateway never executes it twice

        for attempt in (1, 2):
            cfg = self.key_configs(refresh=attempt == 2)[0]
            pending = PendingRequest(cfg)
            enc_req, rctx = pending.seal(self._build(pending, method, path, list(hdrs.items()), body, rid))
            r = self._http.post(f"{self.prefix}/ohttp", content=enc_req, headers={"content-type": MEDIA_REQUEST})
            if r.status_code == 422 and attempt == 1:
                continue  # key rotated: refetch the signed bundle and retry with the SAME request id
            break
        if r.status_code != 200:
            raise PQCError(f"gateway rejected the request before decryption: HTTP {r.status_code}")
        try:
            resp = BResponse.decode(rctx.decapsulate(r.content))  # raises DecryptionError if forged
        except BHTTPError as exc:
            raise PQCError(f"malformed inner response: {exc}") from None
        except DecryptionError:
            raise DecryptionError("response authentication FAILED - modified or forged by an intermediary") from None
        err = resp.header("pq-error")
        if err == "duplicate_request":
            raise DuplicateRequestError("gateway already processed this request id; it was not executed again")
        if err == "receipt_unavailable":
            up = resp.header("pq-upstream-status")
            raise ReceiptUnavailableError(int(up) if up and up.isdigit() else None)
        return PQResponse(resp.status, httpx.Headers(resp.headers), resp.content)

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
