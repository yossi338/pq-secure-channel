"""Interop with the reference Rust `ohttp` crate (RFC 9458 author; rust-hpke backend, no OpenSSL).

Build once:  cargo build --release --manifest-path interop/rust-ohttp/Cargo.toml
The tests are skipped when the binary is missing (CI builds it in the `interop` job).
"""
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from demo.backend_app import app as backend_app  # noqa: E402
from pqchannel.bhttp import Request, Response  # noqa: E402
from pqchannel.ohttp import GatewayKeys, KeyConfig, KeyRing, decapsulate_request, encapsulate_request  # noqa: E402
from pqchannel.ohttp_gateway import create_ohttp_gateway_app  # noqa: E402
from pqchannel.pqc2 import H_REQUEST_ID, H_TIMESTAMP  # noqa: E402

BIN = ROOT / "interop" / "rust-ohttp" / "target" / "release" / "ohttp-interop"
pytestmark = pytest.mark.skipif(not BIN.exists(), reason="Rust interop binary not built")


class Peer:
    def __init__(self, mode):
        self.p = subprocess.Popen([str(BIN), mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def send(self, data: bytes):
        self.p.stdin.write(data.hex() + "\n")
        self.p.stdin.flush()

    def recv(self) -> bytes:
        line = self.p.stdout.readline()
        assert line, "rust peer exited"
        return bytes.fromhex(line.strip())

    def close(self):
        self.p.stdin.close()
        assert self.p.wait(10) == 0


def test_rust_client_to_python_gateway_message_level():
    ring = KeyRing()
    gk = ring.rotate()
    peer = Peer("client")
    req = Request("POST", "https", "gw", "/orders", [("content-type", "text/plain")], b"from rust").encode()
    peer.send(gk.config.encode())
    peer.send(req)
    enc_req = peer.recv()
    assert enc_req[1:3] == b"\x64\x7a"  # X-Wing
    plain, sctx, _ = decapsulate_request(ring.by_id(), enc_req)
    assert plain == req
    peer.send(sctx.encapsulate(Response(201, [("x", "y")], b"to rust").encode()))
    assert Response.decode(peer.recv()).content == b"to rust"
    peer.close()


def test_python_client_to_rust_gateway():
    peer = Peer("server")
    cfg = KeyConfig.decode(peer.recv())
    assert cfg.kem_id == 0x647A and cfg.key_id == 7
    req = Request("GET", "https", "gw", "/x", [("a", "b")], b"from python").encode()
    enc_req, cctx = encapsulate_request(cfg, req)
    peer.send(enc_req)
    assert peer.recv() == req
    peer.send(Response(200, [], b"answer").encode())
    assert Response.decode(cctx.decapsulate(peer.recv())).content == b"answer"
    peer.close()


def test_rust_client_through_full_gateway_http():
    ring = KeyRing()
    gk = ring.rotate()
    http = TestClient(create_ohttp_gateway_app(GatewayKeys(keyring=ring), upstream_app=backend_app))
    peer = Peer("client")
    hdrs = [(H_TIMESTAMP, str(int(time.time()))), (H_REQUEST_ID, "12" * 16)]
    peer.send(gk.config.encode())
    peer.send(Request("GET", "https", "gw", "/api/accounts/1001", hdrs).encode())
    r = http.post("/pqc/v2/ohttp", content=peer.recv(), headers={"content-type": "message/ohttp-req"})
    assert r.status_code == 200 and b"Israel" not in r.content
    peer.send(r.content)
    resp = Response.decode(peer.recv())
    assert resp.status == 200 and b"Israel Israeli" in resp.content
    peer.close()
