"""
PQC-2 profile of Oblivious HTTP: the few rules pqchannel adds on top of RFC 9458 / RFC 9292.

Inner (encrypted) request header fields, all stripped by the gateway before forwarding:

  pq-timestamp   unix seconds when the client built the request. The gateway rejects requests
                 outside +-``window`` seconds (bounds how long a captured request can be replayed).
  pq-request-id  32 hex chars, random per logical request and REUSED on retry. The gateway refuses
                 a second request with the same id inside the window, so a retry can never execute
                 a POST twice (fixes the v0.2 "forged 401 -> double POST" issue).
  pq-client-id   client identity name (only with client authentication)
  pq-client-sig  base64 pqchannel hybrid signature, MUST be the last header field. Signed message:
                     enc || SHA-256(known-length BHTTP encoding of the request without this field)
                 with context "pqchannel ohttp client auth v1". Binding ``enc`` ties the signature to
                 this one HPKE encapsulation, so it cannot be cut and pasted into another request.
"""
from __future__ import annotations

import hashlib

from .bhttp import Request

H_TIMESTAMP = "pq-timestamp"
H_REQUEST_ID = "pq-request-id"
H_CLIENT_ID = "pq-client-id"
H_CLIENT_SIG = "pq-client-sig"
PQ_HEADERS = frozenset({H_TIMESTAMP, H_REQUEST_ID, H_CLIENT_ID, H_CLIENT_SIG})
CLIENT_AUTH_CONTEXT = b"pqchannel ohttp client auth v1"
PROFILE = "PQC-2"


def client_auth_message(enc: bytes, request_without_sig: Request) -> bytes:
    return bytes(enc) + hashlib.sha256(request_without_sig.encode()).digest()
