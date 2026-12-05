"""
The ATTACKER: a TLS-terminating man-in-the-middle proxy.

The client trusts the attacker's CA, so TLS is fully "opened" here: the proxy
sees every byte of every request and response in clear, logs it, and can
modify or forge traffic before re-encrypting it towards the real server.

Modes (switch at runtime with POST /__mitm/mode {"mode": "..."}):
  passive      - read and record everything (harvest-now-decrypt-later)
  tamper       - flip one bit in every encrypted PQC record / OHTTP request
  impersonate  - PQC-1: answer the handshake with the attacker's own keys;
                 PQC-2: serve the attacker's own (self-signed) gateway key bundle

    python -m demo.mitm_proxy --port 8443 --cert demo/out/mitm.crt --key demo/out/mitm.key \
        --target https://localhost:9443 --target-ca demo/out/legit-ca.pem \
        --legacy-target http://127.0.0.1:8001 --attacker-identity demo/out/attacker_identity.json
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import httpx
from fastapi import FastAPI, Request, Response

from pqchannel.crypto import b64d, b64e
from pqchannel.keys import load_identity
from pqchannel.protocol import server_respond

HOP = {"host", "content-length", "connection", "transfer-encoding", "content-encoding"}
MODES = {"passive", "tamper", "impersonate"}


def create_mitm_app(target: str, target_ca: str | bool, legacy_target: str | None,
                    attacker_identity_path: str, capture_file: str, target_v2: str | None = None,
                    attacker_bundle: str | None = None) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    state = {"mode": "passive", "captures": []}
    attacker_identity = load_identity(attacker_identity_path)
    pq_upstream = httpx.AsyncClient(base_url=target, verify=target_ca, timeout=30)
    legacy_upstream = httpx.AsyncClient(base_url=legacy_target, timeout=30) if legacy_target else None
    v2_upstream = httpx.AsyncClient(base_url=target_v2, verify=target_ca, timeout=30) if target_v2 else None
    evil_bundle = Path(attacker_bundle).read_bytes() if attacker_bundle else None
    capture_path = Path(capture_file)
    capture_path.parent.mkdir(parents=True, exist_ok=True)

    def record(direction: str, method: str, path: str, body: bytes, mode: str):
        if path.startswith("/pqc/v2/"):  # binary OHTTP: show it the way an attacker would, as hex
            text = body.hex()
        else:
            text = body.decode("utf-8", errors="replace")
        entry = {"ts": time.time(), "mode": mode, "direction": direction, "method": method,
                 "path": path, "body": text}
        state["captures"].append(entry)
        with capture_path.open("a") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    # ---- attacker's control panel (demo only) ---------------------------- #
    @app.post("/__mitm/mode")
    async def set_mode(req: Request):
        mode = (await req.json()).get("mode")
        if mode not in MODES:
            return Response(status_code=400, content=f"mode must be one of {sorted(MODES)}")
        state["mode"] = mode
        return {"mode": mode}

    @app.get("/__mitm/captures")
    async def captures():
        return state["captures"]

    @app.post("/__mitm/clear")
    async def clear():
        state["captures"].clear()
        return {"ok": True}

    # ---- the interception itself ----------------------------------------- #
    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
    async def intercept(path: str, req: Request):
        mode = state["mode"]
        full_path = "/" + path + (f"?{req.url.query}" if req.url.query else "")
        body = await req.body()
        record("client->server", req.method, full_path, body, mode)

        is_pqc = full_path.startswith("/pqc/")
        if mode == "impersonate" and full_path.startswith("/pqc/v1/handshake"):
            # Pretend to be the server: run our own handshake with our own keys.
            sh, _ = server_respond(attacker_identity, json.loads(body))
            out = json.dumps(sh).encode()
            record("server->client [FORGED]", req.method, full_path, out, mode)
            return Response(content=out, media_type="application/json")

        is_v2 = full_path.startswith("/pqc/v2/") or full_path.startswith("/.well-known/ohttp-keys")
        if mode == "impersonate" and full_path.startswith("/pqc/v2/keys") and evil_bundle:
            record("server->client [FORGED key bundle]", req.method, full_path, evil_bundle, mode)
            return Response(content=evil_bundle, media_type="application/pqchannel-ohttp-keys")
        if mode == "tamper" and full_path.startswith("/pqc/v2/ohttp"):
            b = bytearray(body)
            b[len(b) // 2] ^= 0x01  # flip a single bit of the encrypted request
            body = bytes(b)
            record("client->server [MODIFIED]", req.method, full_path, body, mode)

        if mode == "tamper" and full_path.startswith("/pqc/v1/msg"):
            env = json.loads(body)
            ct = bytearray(b64d(env["ct"]))
            ct[len(ct) // 2] ^= 0x01  # flip a single bit
            env["ct"] = b64e(bytes(ct))
            body = json.dumps(env).encode()
            record("client->server [MODIFIED]", req.method, full_path, body, mode)

        upstream = v2_upstream if is_v2 else (pq_upstream if is_pqc else legacy_upstream)
        if upstream is None:
            return Response(status_code=502, content="no upstream")
        headers = {k: v for k, v in req.headers.items() if k.lower() not in HOP}
        r = await upstream.request(req.method, full_path, headers=headers, content=body)
        record("server->client", req.method, full_path, r.content, mode)
        return Response(content=r.content, status_code=r.status_code,
                        headers={k: v for k, v in r.headers.items() if k.lower() not in HOP})

    return app


def main():
    import uvicorn

    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--target", required=True, help="real PQ gateway, e.g. https://localhost:9443")
    ap.add_argument("--target-ca", required=True)
    ap.add_argument("--legacy-target", help="the backend reached WITHOUT the PQ layer (for comparison)")
    ap.add_argument("--attacker-identity", required=True)
    ap.add_argument("--capture-file", default="demo/out/mitm_capture.jsonl")
    ap.add_argument("--target-v2", help="real PQC-2 (OHTTP) gateway, e.g. https://localhost:9444")
    ap.add_argument("--attacker-bundle", help="attacker's own signed key bundle (impersonation)")
    a = ap.parse_args()
    app = create_mitm_app(a.target, a.target_ca, a.legacy_target, a.attacker_identity, a.capture_file,
                          a.target_v2, a.attacker_bundle)
    uvicorn.run(app, host=a.host, port=a.port, ssl_certfile=a.cert, ssl_keyfile=a.key, log_level="warning")


if __name__ == "__main__":
    main()
