import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from demo.backend_app import app as backend_app  # noqa: E402
from pqchannel import HandshakeError, IdentityKey, IntegrityError, PQClient, PQCError  # noqa: E402
from pqchannel.crypto import b64d, b64e  # noqa: E402
from pqchannel.keys import load_identity, load_public_identity, save_identity  # noqa: E402
from pqchannel.protocol import ClientHandshake, server_respond  # noqa: E402
from pqchannel.server import create_gateway_app  # noqa: E402


@pytest.fixture(scope="module")
def identity():
    return IdentityKey.generate()


@pytest.fixture()
def gateway(identity):
    return TestClient(create_gateway_app(identity, upstream_app=backend_app))


def make_client(gateway, fingerprint):
    return PQClient("http://testserver", fingerprint, http_client=gateway)


def test_end_to_end_get_and_post(gateway, identity):
    c = make_client(gateway, identity.public().fingerprint())
    r = c.get("/api/accounts/1001")
    assert r.status_code == 200 and r.json()["customer_name"] == "Israel Israeli"
    r = c.post("/api/orders", json={"account_id": "1001", "amount": 950, "description": "desk"})
    assert r.json()["status"] == "received"


def test_wire_contains_no_plaintext(gateway, identity):
    seen = []
    gateway.event_hooks["request"].append(lambda req: seen.append(req.read()))
    gateway.event_hooks["response"].append(lambda resp: seen.append(resp.read()))
    c = make_client(gateway, identity.public().fingerprint())
    assert c.get("/api/accounts/1001").status_code == 200
    wire = b"".join(seen)
    assert b"TOP-SECRET" not in wire and b"Israel Israeli" not in wire and b"/api/accounts" not in wire


def test_wrong_fingerprint_is_rejected(gateway):
    c = make_client(gateway, IdentityKey.generate().public().fingerprint())
    with pytest.raises(HandshakeError, match="MISMATCH"):
        c.get("/api/accounts/1001")


def test_forged_signature_is_rejected(identity):
    ch_obj = ClientHandshake(identity.public().fingerprint())
    sh, _ = server_respond(identity, ch_obj.client_hello())
    sig = bytearray(b64d(sh["signature"]))
    sig[100] ^= 1  # corrupt the ML-DSA part only
    sh["signature"] = b64e(bytes(sig))
    with pytest.raises(HandshakeError, match="signature"):
        ch_obj.process_server_hello(sh)


def test_substituted_key_share_is_rejected(identity):
    """Attacker keeps the real (signed) identity but swaps the ML-KEM ciphertext."""
    ch_obj = ClientHandshake(identity.public().fingerprint())
    hello = ch_obj.client_hello()
    sh, _ = server_respond(identity, hello)
    other, _ = server_respond(identity, ClientHandshake(identity.public().fingerprint()).client_hello())
    sh["mlkem768_ct"] = other["mlkem768_ct"]
    with pytest.raises(HandshakeError):
        ch_obj.process_server_hello(sh)


def test_tampered_record_rejected_and_replay_blocked(gateway, identity):
    c = make_client(gateway, identity.public().fingerprint())
    s = c.connect()
    seq, ct = s.seal_next(json.dumps({"method": "GET", "path": "/health", "headers": {}, "body": ""}).encode())
    bad = bytearray(ct)
    bad[5] ^= 0x01
    r = gateway.post("/pqc/v1/msg", json={"session_id": s.session_id, "seq": seq, "ct": b64e(bytes(bad))})
    assert r.status_code == 400 and r.json()["error"] == "integrity_failure"
    env = {"session_id": s.session_id, "seq": seq, "ct": b64e(ct)}
    assert gateway.post("/pqc/v1/msg", json=env).status_code == 200
    r = gateway.post("/pqc/v1/msg", json=env)  # replay
    assert r.status_code == 409 and r.json()["error"] == "replay_detected"


def test_tampered_response_detected(gateway, identity):
    def corrupt(resp):
        if resp.request.url.path.endswith("/msg"):
            resp.read()
            env = json.loads(resp.content)
            ct = bytearray(b64d(env["ct"]))
            ct[0] ^= 1
            env["ct"] = b64e(bytes(ct))
            resp._content = json.dumps(env).encode()

    gateway.event_hooks["response"].append(corrupt)
    c = make_client(gateway, identity.public().fingerprint())
    with pytest.raises(IntegrityError):
        c.get("/health")


def test_session_expiry_rehandshakes(identity):
    app = create_gateway_app(identity, upstream_app=backend_app, session_ttl=1)
    c = make_client(TestClient(app), identity.public().fingerprint())
    c.connect()
    import time
    time.sleep(1.2)
    assert c.get("/health").status_code == 200  # transparently re-handshakes


def test_key_files_roundtrip(tmp_path, identity):
    priv, pub = save_identity(identity, tmp_path / "id.json")
    assert (priv.stat().st_mode & 0o777) == 0o600
    assert load_identity(priv).public() == identity.public()
    assert load_public_identity(pub).fingerprint() == identity.public().fingerprint()


def test_malformed_handshake(gateway):
    r = gateway.post("/pqc/v1/handshake", json={"v": "PQC-1", "suite": "nope"})
    assert r.status_code == 400
    r = gateway.post("/pqc/v1/msg", json={"session_id": "x", "seq": 1, "ct": "AAAA"})
    assert r.status_code == 400  # strict envelope validation
    r = gateway.post("/pqc/v1/msg", json={"session_id": "0" * 32, "seq": 1, "ct": "AAAA"})
    assert r.status_code == 401
    with pytest.raises(PQCError):
        b64d("!!notbase64")
