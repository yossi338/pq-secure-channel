"""Regression tests for the findings of the independent QA / security review (v0.1 -> v0.2)."""
import json
import os
import threading

import pytest
from fastapi import FastAPI, Request, Response
from fastapi.testclient import TestClient

from pqchannel import IdentityKey, PQClient, SessionExpiredError, save_identity
from pqchannel.crypto import b64e
from pqchannel.keys import load_public_identity
from pqchannel.protocol import ClientHandshake
from pqchannel.server import create_gateway_app, normalize_path

echo = FastAPI()


@echo.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def _echo(path: str, request: Request):
    if path == "login":
        r = Response(content=b"ok")
        r.set_cookie("SESSIONID", "victim-secret")
        r.set_cookie("second", "2")
        return r
    if path == "orders":
        echo.state.orders = getattr(echo.state, "orders", 0) + 1
    return {"path": "/" + path, "query": request.url.query, "headers": dict(request.headers)}


@pytest.fixture(scope="module")
def identity():
    return IdentityKey.generate()


def gw(identity, **kw):
    return TestClient(create_gateway_app(identity, upstream_app=echo, **kw))


def client(gateway, identity):
    return PQClient("http://testserver", identity.public().fingerprint(), http_client=gateway)


# H1 ---------------------------------------------------------------------------
def test_no_cookie_sharing_between_clients(identity):
    g = gw(identity)
    victim, other = client(g, identity), client(g, identity)
    assert victim.get("/login").status_code == 200
    seen = other.get("/whoami").json()["headers"]
    assert "cookie" not in seen


# L3 ---------------------------------------------------------------------------
def test_multiple_set_cookie_headers_preserved(identity):
    r = client(gw(identity), identity).get("/login")
    assert len(r.headers.get_list("set-cookie")) == 2


# H2 ---------------------------------------------------------------------------
def test_post_not_resent_after_unauthenticated_401(identity):
    """MITM lets the POST reach the server, then forges a 401: the SDK must NOT re-send it."""
    g = gw(identity)
    c = client(g, identity)
    c.connect()
    echo.state.orders = 0
    forged = {"done": False}

    def forge(resp):
        if resp.request.url.path.endswith("/msg") and not forged["done"]:
            forged["done"] = True
            resp.status_code = 401
            resp._content = json.dumps({"error": "unknown_session"}).encode()

    g.event_hooks["response"].append(forge)
    with pytest.raises(SessionExpiredError):
        c.post("/orders", json={"a": 1})
    assert echo.state.orders == 1  # executed once, not twice


def test_get_is_transparently_retried_on_expiry(identity):
    import time
    c = client(gw(identity, session_ttl=1), identity)
    first = c.connect()
    time.sleep(1.2)
    assert c.get("/x").status_code == 200
    assert c.session.session_id != first.session_id


# M1 ---------------------------------------------------------------------------
def test_size_limits(identity):
    g = gw(identity, max_message_bytes=64 * 1024)
    r = g.post("/pqc/v1/msg", content=b"{" + b" " * 100_000 + b"}", headers={"content-type": "application/json"})
    assert r.status_code == 413
    r = g.post("/pqc/v1/handshake", content=b"x" * 20_000)
    assert r.status_code == 413


@pytest.mark.parametrize("env", [
    {"session_id": "0" * 32, "seq": 2**64, "ct": "AA=="},
    {"session_id": "0" * 32, "seq": "5", "ct": "AA=="},
    {"session_id": "0" * 32, "seq": 1.9, "ct": "AA=="},
    {"session_id": "0" * 32, "seq": True, "ct": "AA=="},
    {"session_id": ["x"], "seq": 1, "ct": "AA=="},
    {"session_id": "0" * 32, "seq": 0, "ct": "AA=="},
    [1, 2, 3],
])
def test_strict_envelope_validation(identity, env):
    assert gw(identity).post("/pqc/v1/msg", json=env).status_code == 400


def test_errors_are_generic(identity):
    g = gw(identity)
    c = client(g, identity)
    s = c.connect()
    seq, ct = s.seal_next(b"{}")
    env = {"session_id": s.session_id, "seq": seq, "ct": b64e(ct)}
    g.post("/pqc/v1/msg", json=env)
    r = g.post("/pqc/v1/msg", json=env)
    assert r.status_code == 409 and "last" not in r.text and "seq" not in r.json()["message"]


# M2 ---------------------------------------------------------------------------
def test_replayed_client_hello_rejected(identity):
    g = gw(identity)
    hello = ClientHandshake(identity.public().fingerprint()).client_hello()
    assert g.post("/pqc/v1/handshake", json=hello).status_code == 200
    assert g.post("/pqc/v1/handshake", json=hello).status_code == 400


def test_live_sessions_not_evicted_when_full(identity):
    g = gw(identity, max_sessions=3, handshake_rate=0)
    victim = client(g, identity)
    victim.connect()
    for _ in range(2):
        client(g, identity).connect()
    r = g.post("/pqc/v1/handshake", json=ClientHandshake(identity.public().fingerprint()).client_hello())
    assert r.status_code == 503
    assert victim.get("/still-here").status_code == 200


def test_handshake_rate_limit(identity):
    g = gw(identity, handshake_rate=1, handshake_burst=3)
    codes = [g.post("/pqc/v1/handshake",
                    json=ClientHandshake(identity.public().fingerprint()).client_hello()).status_code
             for _ in range(6)]
    assert codes[:3] == [200, 200, 200] and 429 in codes[3:]


def test_unknown_hello_fields_rejected(identity):
    hello = ClientHandshake(identity.public().fingerprint()).client_hello()
    hello["junk"] = "x" * 100
    assert gw(identity).post("/pqc/v1/handshake", json=hello).status_code == 400


# M3 ---------------------------------------------------------------------------
@pytest.mark.parametrize("raw,expected", [
    ("/api/x?a=1", "/api/x?a=1"),
    ("/api/a/./b/", "/api/a/b/"),
    ("/api/../admin", None),
    ("/api/%2e%2e/admin", None),
    ("//evil.com/x", None),
    ("http://evil/x", None),
    ("api/x", None),
    ("/api\\..\\admin", None),
    ("/admin", None),
])
def test_path_policy(raw, expected):
    assert normalize_path(raw, ("/api",)) == expected


def test_gateway_enforces_prefix_method_and_header_policy(identity):
    c = client(gw(identity, allowed_prefixes=("/api",), allowed_methods=("GET", "POST")), identity)
    assert c.get("/admin").status_code == 403
    assert c.get("/api/../admin").status_code == 403
    assert c.delete("/api/x").status_code == 405
    seen = c.get("/api/x", headers={"X-Forwarded-For": "10.0.0.1", "X-Real-IP": "1.2.3.4",
                                     "Authorization": "Bearer user-token"}).json()["headers"]
    assert seen["x-forwarded-for"] == "testclient"  # set by the gateway, not the client
    assert "x-real-ip" not in seen
    assert seen["authorization"] == "Bearer user-token"  # application auth still passes through
    assert seen["x-pqc-channel"] == "PQC-1"


# M4 ---------------------------------------------------------------------------
def test_parallel_requests_on_one_client(identity):
    c = client(gw(identity), identity)
    errors = []

    def worker(i):
        try:
            assert c.get(f"/p/{i}").json()["path"] == f"/p/{i}"
        except Exception as e:  # pragma: no cover
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(24)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == []


# L4 / L8 ------------------------------------------------------------------------
def test_identity_file_permissions_and_overwrite(tmp_path, identity):
    p = tmp_path / "id.json"
    p.write_text("{}")
    os.chmod(p, 0o644)
    from pqchannel import ConfigurationError
    with pytest.raises(ConfigurationError):
        save_identity(identity, p)
    save_identity(identity, p, overwrite=True)
    assert (p.stat().st_mode & 0o777) == 0o600


def test_fingerprint_derived_from_seeds(tmp_path, identity):
    p, _ = save_identity(identity, tmp_path / "id.json")
    d = json.loads(p.read_text())
    d["public"]["fingerprint"] = "0" * 64
    d["public"]["ed25519"] = b64e(b"\x01" * 32)
    p.write_text(json.dumps(d))
    assert load_public_identity(p).fingerprint() == identity.public().fingerprint()


# L5 ---------------------------------------------------------------------------
def test_malformed_server_replies_raise_pqc_errors(identity):
    import httpx
    from pqchannel import PQCError

    def html(request):
        return httpx.Response(200, text="<html>")

    c = PQClient("http://x", identity.public().fingerprint(), http_client=httpx.Client(
        base_url="http://x", transport=httpx.MockTransport(html)))
    with pytest.raises(PQCError):
        c.get("/")
