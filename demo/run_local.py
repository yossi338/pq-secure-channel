"""
One-command local demo: starts three "machines" as separate processes and
runs the attack scenarios.

    backend  http://127.0.0.1:8001   (internal API, knows nothing about PQC)
    gateway  https://localhost:9443  (PQC-1 gateway, legit TLS cert)
    gateway2 https://localhost:9444  (PQC-2 OHTTP + X-Wing gateway, legit TLS cert)
    mitm     https://localhost:8443  (attacker, TLS terminated with attacker CA)
    client   this process            (trusts the attacker CA -> TLS is broken)

    python -m demo.run_local
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import httpx

from demo import pki, scenarios

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "demo" / "out"


def wait(url: str, verify, name: str, timeout: float = 20):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            if httpx.get(url, verify=verify, timeout=1).status_code < 500:
                print(f"  {name:<8} up  ({url})")
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"{name} did not start - see {OUT}/{name}.log")


def main() -> int:
    # Local demo traffic must never go through a corporate HTTP proxy.
    for var in ("NO_PROXY", "no_proxy"):
        os.environ[var] = ",".join(filter(None, [os.environ.get(var), "localhost", "127.0.0.1"]))
    if OUT.exists():
        shutil.rmtree(OUT)
    info = pki.generate(OUT)
    print(f"server identity fingerprint (pinned by client): {info['fingerprint']}")

    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(ROOT / "src"), str(ROOT)]))
    py = sys.executable
    cmds = {
        "backend": [py, "-m", "uvicorn", "demo.backend_app:app", "--host", "127.0.0.1", "--port", "8001",
                    "--log-level", "warning"],
        "gateway": [py, "-m", "pqchannel.cli", "serve", "--identity", str(OUT / "server_identity.json"),
                    "--upstream", "http://127.0.0.1:8001", "--host", "127.0.0.1", "--port", "9443",
                    "--tls-cert", str(OUT / "gateway.crt"), "--tls-key", str(OUT / "gateway.key")],
        "gateway2": [py, "-m", "pqchannel.cli", "ohttp-serve", "--keyring", str(OUT / "gateway_keys.json"),
                     "--bundle", str(OUT / "gateway_bundle.bin"), "--upstream", "http://127.0.0.1:8001",
                     "--host", "127.0.0.1", "--port", "9444",
                     "--tls-cert", str(OUT / "gateway.crt"), "--tls-key", str(OUT / "gateway.key")],
        "mitm": [py, "-m", "demo.mitm_proxy", "--host", "127.0.0.1", "--port", "8443",
                 "--cert", str(OUT / "mitm.crt"), "--key", str(OUT / "mitm.key"),
                 "--target", "https://localhost:9443", "--target-ca", str(OUT / "legit-ca.pem"),
                 "--legacy-target", "http://127.0.0.1:8001",
                 "--attacker-identity", str(OUT / "attacker_identity.json"),
                 "--capture-file", str(OUT / "mitm_capture.jsonl"),
                 "--target-v2", "https://localhost:9444", "--attacker-bundle", str(OUT / "attacker_bundle.bin")],
    }
    procs = []
    try:
        print("starting processes...")
        for name, cmd in cmds.items():
            log = open(OUT / f"{name}.log", "w")
            procs.append(subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT))
        wait("http://127.0.0.1:8001/health", True, "backend")
        wait("https://localhost:9443/healthz", str(OUT / "legit-ca.pem"), "gateway")
        wait("https://localhost:9444/healthz", str(OUT / "legit-ca.pem"), "gateway2")
        wait("https://localhost:8443/__mitm/captures", str(OUT / "attacker-ca.pem"), "mitm")
        ok = scenarios.run("https://localhost:8443", OUT)
        print(f"\n  gateway security log: {OUT / 'gateway.log'}")
        return 0 if ok else 1
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    sys.exit(main())
