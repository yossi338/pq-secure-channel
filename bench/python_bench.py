"""
Server/gateway-side and Linux-device costs of the Python package (pqchannel) on this host.

    python bench/python_bench.py [--quick] [--out bench/results/python.json]

Methodology: time.perf_counter_ns; warm-up before each case; the garbage collector is disabled
while sampling; fast operations are timed in batches so that one sample lasts >= ~20 us (the batch
size is recorded) and the reported per-operation times are batch means; median and p95 over all
samples. Operations that cannot be repeated on the same input (session accept and open: replay
protection) are timed one call per fresh input. Results are specific to this machine and to the
installed cryptography / OpenSSL.
"""
from __future__ import annotations

import argparse
import asyncio
import gc
import json
import math
import os
import platform
import statistics
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO / "src"))          # benchmark the working tree, not an installed copy

import cryptography  # noqa: E402
from cryptography.hazmat.backends.openssl import backend as _ossl  # noqa: E402

import pqchannel  # noqa: E402
from pqchannel import _schemes as S  # noqa: E402
from pqchannel import envelope, kem, session, sign  # noqa: E402

PAYLOADS = (16, 64, 256, 1024, 16384)
SESSION_KEMS = (("X-Wing", "hybrid", "ML-KEM-768"), ("ML-KEM-768", "pq", "ML-KEM-768"),
                ("ML-KEM-1024", "pq", "ML-KEM-1024"))
DEVICE_ID = b"meter-0042"
AAD = b"dev/meter-0042/up"


# --------------------------------------------------------------------------- #
# timing
# --------------------------------------------------------------------------- #
class Budget:
    def __init__(self, quick: bool):
        self.quick = quick
        self.min_time = 0.08 if quick else 1.0         # seconds of sampling per case
        self.min_samples = 15 if quick else 50
        self.max_samples = 2000 if quick else 20000
        self.each_n = 60 if quick else 400              # fresh inputs for one-shot ops


def _summ(samples_ns: list[float], batch: int) -> dict:
    s = sorted(samples_ns)
    med = statistics.median(s)
    p95 = s[min(len(s) - 1, math.ceil(0.95 * len(s)) - 1)]
    return {"median_us": round(med / 1e3, 3), "p95_us": round(p95 / 1e3, 3),
            "ops_per_s": round(1e9 / med, 1) if med else None, "samples": len(s), "batch": batch}


def measure(fn, b: Budget) -> dict:
    """Repeatable operation: warm up, pick a batch size, sample until the time budget is spent."""
    t_end = time.perf_counter() + 0.03
    n = 0
    while n < 5 or time.perf_counter() < t_end:      # warm-up
        fn()
        n += 1
    t0 = time.perf_counter_ns()
    for _ in range(5):
        fn()
    est = (time.perf_counter_ns() - t0) / 5
    batch = max(1, int(20_000 / est)) if est < 20_000 else 1
    samples: list[float] = []
    gc_was = gc.isenabled()
    gc.disable()
    try:
        deadline = time.perf_counter() + b.min_time
        while len(samples) < b.max_samples and (len(samples) < b.min_samples or time.perf_counter() < deadline):
            t0 = time.perf_counter_ns()
            for _ in range(batch):
                fn()
            samples.append((time.perf_counter_ns() - t0) / batch)
    finally:
        if gc_was:
            gc.enable()
    return _summ(samples, batch)


def measure_each(fn, inputs: list, warmup: int = 5) -> dict:
    """One call per fresh input (operations with replay protection)."""
    for x in inputs[:warmup]:
        fn(x)
    samples = []
    gc_was = gc.isenabled()
    gc.disable()
    try:
        for x in inputs[warmup:]:
            t0 = time.perf_counter_ns()
            fn(x)
            samples.append(time.perf_counter_ns() - t0)
    finally:
        if gc_was:
            gc.enable()
    return _summ(samples, 1)


# --------------------------------------------------------------------------- #
# cases
# --------------------------------------------------------------------------- #
def bench_sessions(b: Budget) -> list[dict]:
    rows = []
    sig_kp = sign.generate_keypair()               # default hybrid Ed25519 + ML-DSA-65
    for name, mode, param in SESSION_KEMS:
        keys = kem.generate_keypair(mode=mode, param=param)
        psk = os.urandom(32)
        auths = [("none", {}), ("psk", {"psk": psk})]
        if name == "X-Wing":
            auths.append(("signature (Ed25519+ML-DSA-65)", {"signing_key": sig_kp.private_key}))
        for auth, kw in auths:
            server = session.SessionServer(
                keys.private_key, device_psks={DEVICE_ID: psk} if auth == "psk" else None,
                device_keys={DEVICE_ID: sig_kp.public_key} if auth.startswith("signature") else None,
                require_device_auth=auth != "none", max_sessions=10 ** 7, idle_timeout=None)
            create = measure(lambda: session.DeviceSession.connect(keys.public_key, device_id=DEVICE_ID, **kw), b)
            n = b.each_n if not auth.startswith("signature") else max(30, b.each_n // 4)
            hellos = [session.DeviceSession.connect(keys.public_key, device_id=DEVICE_ID, **kw)[1] for _ in range(n)]
            accept = measure_each(server.accept, hellos)
            rows.append({"kem": name, "auth": auth, "hello_bytes": len(hellos[0]),
                         "device_create": create, "server_accept": accept})
            print(f"  session {name:12s} {auth:32s} create {create['median_us']:9.1f} us  "
                  f"accept {accept['median_us']:9.1f} us  hello {len(hellos[0])} B", file=sys.stderr)
    return rows


def bench_messages(b: Budget) -> list[dict]:
    keys = kem.generate_keypair()
    server = session.SessionServer(keys.private_key, max_sessions=10 ** 6, idle_timeout=None)
    rows = []
    for size in PAYLOADS:
        dev, hello = session.DeviceSession.connect(keys.public_key, device_id=DEVICE_ID)
        srv = server.accept(hello)
        payload = os.urandom(size)
        down_aad = b"dev/meter-0042/down"
        dev_seal = measure(lambda: dev.seal(payload, AAD), b)
        srv_seal = measure(lambda: srv.seal(payload, down_aad), b)
        # opens: fresh, in-order messages (the replay window rejects repeats)
        n = b.each_n * (4 if size <= 1024 else 1)
        ups = [dev.seal(payload, AAD) for _ in range(n)]
        downs = [srv.seal(payload, down_aad) for _ in range(n)]
        srv_open = measure_each(lambda m: server.open(m, AAD), ups)
        dev_open = measure_each(lambda m: dev.open(m, down_aad), downs)
        row = {"payload_bytes": size, "message_bytes": len(ups[0]),
               "device_seal": dev_seal, "server_open": srv_open, "server_seal": srv_seal, "device_open": dev_open}
        for k in ("device_seal", "server_open", "server_seal", "device_open"):
            row[k]["MB_per_s"] = round(size / row[k]["median_us"], 2)     # bytes/us == MB/s
        rows.append(row)
        print(f"  message {size:6d} B  seal {dev_seal['median_us']:7.2f} us  open(server) "
              f"{srv_open['median_us']:7.2f} us", file=sys.stderr)
    return rows


def bench_kem_and_envelope(b: Budget) -> list[dict]:
    rows = []
    msg = os.urandom(1024)
    for s in S.KEM_SCHEMES.values():
        if s.legacy:
            continue
        mode, param = s.mode, s.mlkem or "ML-KEM-768"
        kp = kem.generate_keypair(mode=mode, param=param)
        ct, _ = kem.encapsulate(kp.public_key)
        sealed = envelope.seal(kp.public_key, msg)
        row = {"kem": s.name, "public_key_bytes": len(kp.public_key), "ciphertext_bytes": len(ct),
               "envelope_overhead_bytes": len(sealed) - len(msg),
               "keygen": measure(lambda: kem.generate_keypair(mode=mode, param=param), b),
               "encapsulate": measure(lambda: kem.encapsulate(kp.public_key), b),
               "decapsulate": measure(lambda: kem.decapsulate(kp.private_key, ct), b),
               "envelope_seal_1KiB": measure(lambda: envelope.seal(kp.public_key, msg), b),
               "envelope_open_1KiB": measure(lambda: envelope.open(kp.private_key, sealed), b)}
        rows.append(row)
        print(f"  kem {s.name:16s} envelope seal {row['envelope_seal_1KiB']['median_us']:8.1f} us  open "
              f"{row['envelope_open_1KiB']['median_us']:8.1f} us", file=sys.stderr)
    return rows


def bench_signatures(b: Budget) -> list[dict]:
    rows = []
    msg = os.urandom(1024)
    for s in S.SIG_SCHEMES.values():
        mode, param = s.mode, s.mldsa or "ML-DSA-65"
        kp = sign.generate_keypair(mode=mode, param=param)
        sig = sign.sign(kp.private_key, msg)
        rows.append({"scheme": s.name, "public_key_bytes": len(kp.public_key), "signature_bytes": len(sig),
                     "keygen": measure(lambda: sign.generate_keypair(mode=mode, param=param), b),
                     "sign_1KiB": measure(lambda: sign.sign(kp.private_key, msg), b),
                     "verify_1KiB": measure(lambda: sign.verify(kp.public_key, msg, sig), b)})
        print(f"  sig {s.name:18s} sign {rows[-1]['sign_1KiB']['median_us']:8.1f} us  verify "
              f"{rows[-1]['verify_1KiB']['median_us']:8.1f} us", file=sys.stderr)
    return rows


def bench_ohttp(b: Budget) -> dict:
    """(a) OHTTP encapsulation round trip, pure crypto + BHTTP, in-process.
    (b) Full gateway: OHTTPClient -> FastAPI gateway -> in-process upstream app, through
    Starlette's TestClient (no sockets), against a plain request to the same upstream through the
    same TestClient as baseline. (b) is dominated by framework overhead and is skipped if the
    gateway extras (fastapi, httpx) are not installed."""
    from pqchannel import hpke
    from pqchannel.bhttp import Request as BRequest
    from pqchannel.bhttp import Response as BResponse
    from pqchannel.ohttp import GatewayKey, decapsulate_request, encapsulate_request

    res: dict = {}
    body = os.urandom(256)
    for kem_obj in (hpke.KEM_XWING, hpke.KEM_MLKEM768):
        gk = GatewayKey.generate(1, kem_obj)
        cfg, keys = gk.config, {1: gk}
        req = BRequest("POST", "https", "api.example", "/v1/telemetry",
                       [("content-type", "application/octet-stream")], body).encode()
        resp = BResponse(200, [("content-type", "application/json")], b'{"ok":true}').encode()

        def roundtrip():
            enc_req, cctx = encapsulate_request(cfg, req)
            inner, sctx, _ = decapsulate_request(keys, enc_req)
            BRequest.decode(inner)
            BResponse.decode(cctx.decapsulate(sctx.encapsulate(resp)))

        enc_req, _ = encapsulate_request(cfg, req)
        key = f"encapsulation_roundtrip_{kem_obj.name}"
        res[key] = {**measure(roundtrip, b), "request_bytes": len(enc_req), "inner_request_bytes": len(req)}
        print(f"  ohttp encapsulation round trip {kem_obj.name}: {res[key]['median_us']:.1f} us", file=sys.stderr)
    try:
        from fastapi.testclient import TestClient
        from starlette.applications import Starlette
        from starlette.responses import Response
        from starlette.routing import Route

        from pqchannel.ohttp import GatewayKeys, KeyBundle, KeyRing
        from pqchannel.ohttp_client import OHTTPClient
        from pqchannel.ohttp_gateway import create_ohttp_gateway_app
        from pqchannel.signers import LocalSigner
    except ImportError as e:
        res["gateway_roundtrip"] = {"skipped": f"gateway extras not installed ({e})"}
        return res

    async def echo(request):
        return Response(await request.body(), media_type="application/octet-stream")

    upstream = Starlette(routes=[Route("/api/echo", echo, methods=["POST"])])

    signer = LocalSigner.generate()
    ring = KeyRing()
    ring.rotate()
    keys = GatewayKeys(keyring=ring, bundle=KeyBundle.create([k.config for k in ring.active()], signer).encode())
    app = create_ohttp_gateway_app(keys, upstream_app=upstream, rate=1e9)
    with TestClient(app) as http, TestClient(upstream) as plain:
        client = OHTTPClient("http://testserver", signer.fingerprint(), http_client=http)
        r = client.post("/api/echo", data=body)
        if r.status_code != 200 or r.content != body:
            raise RuntimeError(f"OHTTP gateway self-check failed: {r.status_code} {r.content[:200]!r}")
        nb = Budget(b.quick)
        nb.max_samples = 300 if b.quick else 2000
        res["gateway_roundtrip"] = {
            "ohttp": measure(lambda: client.post("/api/echo", data=body), nb),
            "plain_baseline": measure(lambda: plain.post("/api/echo", content=body), nb),
            "payload_bytes": len(body), "kem": "X-Wing",
            "note": "in-process ASGI via Starlette TestClient; includes client + gateway + upstream app"}
    g = res["gateway_roundtrip"]
    print(f"  ohttp gateway round trip: {g['ohttp']['median_us']:.0f} us (plain {g['plain_baseline']['median_us']:.0f} us)",
          file=sys.stderr)
    return res


def bench_edge(b: Budget) -> dict:
    """Edge tunnel (EdgeWrap -> EdgeUnwrap -> upstream) over localhost TCP, all in one asyncio loop
    (one core does sealing, opening and the socket I/O of every hop). Upstream is a sink that
    replies with the byte count at EOF. Baseline: the device connects to the sink directly."""
    from pqchannel.edge import EdgeLimits, EdgeUnwrap, EdgeWrap

    total = (8 if b.quick else 64) << 20
    chunk = os.urandom(64 * 1024)

    async def sink(r, w):
        n = 0
        while data := await r.read(1 << 16):
            n += len(data)
        w.write(n.to_bytes(8, "big"))
        await w.drain()
        w.close()

    async def push(port: int) -> float:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        t0 = time.perf_counter()
        sent = 0
        while sent < total:
            w.write(chunk)
            await w.drain()
            sent += len(chunk)
        w.write_eof()
        got = int.from_bytes(await r.readexactly(8), "big")
        dt = time.perf_counter() - t0
        w.close()
        if got != total:
            raise RuntimeError(f"edge benchmark: sink got {got} of {total} bytes")
        return dt

    async def connect_latency(port: int) -> float:
        t0 = time.perf_counter()
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(b"x")
        w.write_eof()
        await r.readexactly(8)
        dt = time.perf_counter() - t0
        w.close()
        return dt

    async def main():
        keys = kem.generate_keypair()
        srv = await asyncio.start_server(sink, "127.0.0.1", 0)
        sink_port = srv.sockets[0].getsockname()[1]
        lim = EdgeLimits(connect_timeout=10, idle_timeout=60)
        unwrap = EdgeUnwrap(keys.private_key, ("127.0.0.1", sink_port), limits=lim, allow_unauthenticated_devices=True)
        _, up = await unwrap.start("127.0.0.1", 0)
        wrap = EdgeWrap(keys.public_key, ("127.0.0.1", up), device_id=DEVICE_ID, limits=lim)
        _, wp = await wrap.start("127.0.0.1", 0)
        try:
            await push(wp)                       # warm-up
            runs = 1 if b.quick else 3
            tun = [await push(wp) for _ in range(runs)]
            raw = [await push(sink_port) for _ in range(runs)]
            lat = [await connect_latency(wp) for _ in range(10 if b.quick else 50)]
            raw_lat = [await connect_latency(sink_port) for _ in range(10 if b.quick else 50)]
        finally:
            await wrap.close()
            await unwrap.close()
            srv.close()
        mb = total / 1e6
        return {"bytes_per_run": total, "runs": runs, "write_chunk_bytes": len(chunk),
                "tunnel_MB_per_s": round(mb / statistics.median(tun), 1),
                "direct_tcp_MB_per_s": round(mb / statistics.median(raw), 1),
                "tunnel_connect_first_byte_ms": round(statistics.median(lat) * 1e3, 3),
                "direct_connect_first_byte_ms": round(statistics.median(raw_lat) * 1e3, 3),
                "note": "single process, single asyncio loop; tunnel = wrap + unwrap on the same core, "
                        "records of up to 16 KiB (edge MAX_CHUNK), X-Wing session, no device auth"}

    r = asyncio.run(main())
    print(f"  edge tunnel {r['tunnel_MB_per_s']} MB/s (direct TCP {r['direct_tcp_MB_per_s']} MB/s), connect+first byte "
          f"{r['tunnel_connect_first_byte_ms']} ms", file=sys.stderr)
    return r


# --------------------------------------------------------------------------- #
def environment() -> dict:
    cpu = platform.processor()
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    return {"cpu": cpu or "unknown", "logical_cpus": os.cpu_count(), "machine": platform.machine(),
            "os": f"{platform.system()} {platform.release()}", "python": platform.python_version(),
            "python_impl": platform.python_implementation(), "cryptography": cryptography.__version__,
            "openssl": _ossl.openssl_version_text(), "pqchannel": getattr(pqchannel, "__version__", "?"),
            "timer": "time.perf_counter_ns", "date": time.strftime("%Y-%m-%d")}


def main(argv: list[str] | None = None) -> dict:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--quick", action="store_true", help="short budgets (CI); numbers are noisier")
    ap.add_argument("--out", default=str(HERE / "results" / "python.json"))
    ap.add_argument("--skip", default="", help="comma-separated: sessions,messages,kem,sign,ohttp,edge")
    a = ap.parse_args(argv)
    b = Budget(a.quick)
    skip = set(filter(None, a.skip.split(",")))
    t0 = time.perf_counter()
    out: dict = {"environment": environment(), "quick": a.quick,
                 "method": {"warmup": True, "gc_disabled_while_sampling": True, "stat": "median and p95",
                            "min_time_s_per_case": b.min_time, "min_samples": b.min_samples}}
    steps = [("sessions", bench_sessions), ("messages", bench_messages), ("kem", bench_kem_and_envelope),
             ("sign", bench_signatures), ("ohttp", bench_ohttp), ("edge", bench_edge)]
    for key, fn in steps:
        if key in skip:
            continue
        print(f"[python] {key}", file=sys.stderr)
        out[key] = fn(b)
    out["runtime_s"] = round(time.perf_counter() - t0, 1)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=2) + "\n")
    print(f"[python] wrote {a.out} ({out['runtime_s']} s)", file=sys.stderr)
    return out


if __name__ == "__main__":
    main()
