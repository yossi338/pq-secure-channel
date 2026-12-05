"""
Attack scenarios. The client's traffic is routed through the attacker's proxy,
and the client trusts the attacker's CA, i.e. TLS gives NO protection.

    python -m demo.scenarios --proxy https://localhost:8443 --pki demo/out
"""
from __future__ import annotations

import argparse
import json
import sys
import textwrap
from pathlib import Path

import httpx

from pqchannel import HandshakeError, InvalidSignatureError, OHTTPClient, PQClient, PQCError

SECRETS = [b"TOP-SECRET-CUSTOMER-DATA", b"Israel Israeli", b"000000018", b"/api/accounts", b"standing desk"]

G, R, Y, B, X = "\033[32m", "\033[31m", "\033[33m", "\033[1m", "\033[0m"


def banner(title: str):
    print(f"\n{B}{'=' * 78}\n{title}\n{'=' * 78}{X}")


def leaked(captures: list[dict]) -> list[str]:
    blob = json.dumps(captures, ensure_ascii=False).encode()
    return [s.decode() for s in SECRETS if s in blob]


def show_capture(captures: list[dict], limit: int = 2):
    for c in captures[:limit]:
        body = c["body"]
        short = body if len(body) < 260 else body[:260] + f"... [{len(body)} chars]"
        print(f"  {Y}[attacker sees] {c['direction']:<26} {c['method']} {c['path']}{X}")
        print(textwrap.indent(textwrap.fill(short, 100), "      "))


def run(proxy: str, pki: Path) -> bool:
    attacker_ca = str(pki / "attacker-ca.pem")
    fingerprint = (pki / "server_fingerprint.txt").read_text().strip()
    admin = httpx.Client(base_url=proxy, verify=attacker_ca, timeout=30)

    def mitm(mode: str):
        admin.post("/__mitm/clear")
        admin.post("/__mitm/mode", json={"mode": mode})

    def caps() -> list[dict]:
        return admin.get("/__mitm/captures").json()

    results: list[tuple[str, bool, str]] = []

    # 0 ---------------------------------------------------------------------
    banner("SCENARIO 0 - Baseline: ordinary HTTPS API call, TLS is broken by the attacker")
    mitm("passive")
    r = httpx.get(f"{proxy}/api/accounts/1001", verify=attacker_ca)
    print(f"  client got HTTP {r.status_code}: {r.json()['customer_name']}")
    c = caps()
    show_capture(c)
    lk = leaked(c)
    print(f"  {R}{B}LEAKED to attacker: {lk}{X}")
    results.append(("0. Plain HTTPS + broken TLS", bool(lk), "data LEAKED (expected - this is the problem)"))

    # 1 ---------------------------------------------------------------------
    banner("SCENARIO 1 - Same attacker, same broken TLS, but over the PQC-1 channel")
    mitm("passive")
    client = PQClient(proxy, fingerprint, verify=attacker_ca)
    r1 = client.get("/api/accounts/1001")
    r2 = client.post("/api/orders", json={"account_id": "1001", "amount": 950, "description": "standing desk"})
    print(f"  client got HTTP {r1.status_code}: {r1.json()['customer_name']} / order {r2.json()['order_id']}")
    c = caps()
    show_capture(c[2:], limit=2)
    lk = leaked(c)
    ok = r1.status_code == 200 and not lk
    print(f"  {G if ok else R}{B}attacker recovered: {lk or 'NOTHING - only ML-KEM/X25519 public values and AES-GCM ciphertext'}{X}")
    results.append(("1. PQC-1 + broken TLS (eavesdrop)", ok, "no plaintext visible" if ok else f"leak {lk}"))
    harvested = [x for x in c if x["direction"] == "client->server" and x["path"].startswith("/pqc/v1/msg")]

    # 2 ---------------------------------------------------------------------
    banner("SCENARIO 2 - Replay: attacker re-sends a captured encrypted request")
    r = admin.post("/pqc/v1/msg", content=harvested[0]["body"], headers={"content-type": "application/json"})
    ok = r.status_code == 409
    print(f"  server answered HTTP {r.status_code}: {r.text}")
    results.append(("2. Replay of captured record", ok, "blocked (409)" if ok else "NOT blocked"))

    # 3 ---------------------------------------------------------------------
    banner("SCENARIO 3 - Tampering: attacker flips ONE bit in an encrypted request")
    mitm("tamper")
    try:
        client.post("/api/orders", json={"account_id": "1001", "amount": 950000, "description": "x"})
        ok, msg = False, "request accepted!"
    except PQCError as e:
        ok, msg = "integrity_failure" in str(e), str(e)[:160]
    print(f"  client error: {msg}")
    results.append(("3. Bit-flip tampering", ok, "rejected by AES-GCM" if ok else msg))

    # 4 ---------------------------------------------------------------------
    banner("SCENARIO 4 - Active MITM: attacker answers the PQ handshake with its own keys")
    mitm("impersonate")
    try:
        PQClient(proxy, fingerprint, verify=attacker_ca).get("/api/accounts/1001")
        ok, msg = False, "client accepted attacker!"
    except HandshakeError as e:
        ok, msg = "MISMATCH" in str(e), str(e)
    print(f"  client error: {msg}")
    results.append(("4. Impersonation / key substitution", ok, "rejected (pinned identity)" if ok else msg))

    mitm("passive")

    # ======================= PQC-2: OHTTP + X-Wing ============================
    sfp_file = pki / "signer_fingerprint.txt"
    if sfp_file.exists():
        signer_fp = sfp_file.read_text().strip()

        banner("SCENARIO 5 - PQC-2 (Oblivious HTTP + X-Wing HPKE): same attacker, same broken TLS")
        mitm("passive")
        c2 = OHTTPClient(proxy, signer_fp, verify=attacker_ca)
        r1 = c2.get("/api/accounts/1001")
        r2 = c2.post("/api/orders", json={"account_id": "1001", "amount": 950, "description": "standing desk"})
        first_order = r2.json()["order_id"]
        print(f"  client got HTTP {r1.status_code}: {r1.json()['customer_name']} / order {first_order}")
        c = caps()
        show_capture([x for x in c if x["path"].startswith("/pqc/v2/ohttp")], limit=2)
        lk = leaked(c)
        ok = r1.status_code == 200 and not lk
        print(f"  {G if ok else R}{B}attacker recovered: {lk or 'NOTHING - only X-Wing encapsulations and AEAD ciphertext'}{X}")
        results.append(("5. PQC-2 + broken TLS (eavesdrop)", ok, "no plaintext visible" if ok else f"leak {lk}"))
        posts = [x for x in c if x["direction"] == "client->server" and x["path"].startswith("/pqc/v2/ohttp")]

        banner("SCENARIO 6 - PQC-2 replay: attacker re-sends the captured encrypted POST (an order)")
        r = admin.post("/pqc/v2/ohttp", content=bytes.fromhex(posts[-1]["body"]),
                       headers={"content-type": "message/ohttp-req"})
        print(f"  replayed request -> HTTP {r.status_code} with an encrypted body the attacker cannot read")
        nxt = c2.post("/api/orders", json={"account_id": "1001", "amount": 1, "description": "next"}).json()["order_id"]
        expected = f"ORD-{int(first_order.split('-')[1]) + 1:05d}"
        ok = nxt == expected
        print(f"  next real order id: {nxt} (expected {expected} -> the replay was {'NOT ' if ok else ''}executed)")
        results.append(("6. PQC-2 replay of captured POST", ok, "blocked (not executed)" if ok else "EXECUTED TWICE"))

        banner("SCENARIO 7 - PQC-2 tampering: attacker flips ONE bit in an encrypted request")
        mitm("tamper")
        try:
            c2.post("/api/orders", json={"account_id": "1001", "amount": 950000, "description": "x"})
            ok, msg = False, "request accepted!"
        except PQCError as e:
            ok, msg = "HTTP 400" in str(e), str(e)[:160]
        print(f"  client error: {msg}")
        results.append(("7. PQC-2 bit-flip tampering", ok, "rejected by HPKE/AEAD" if ok else msg))

        banner("SCENARIO 8 - PQC-2 impersonation: attacker serves its own gateway keys (self-signed)")
        mitm("impersonate")
        try:
            OHTTPClient(proxy, signer_fp, verify=attacker_ca).get("/api/accounts/1001")
            ok, msg = False, "client accepted attacker keys!"
        except InvalidSignatureError as e:
            ok, msg = "MISMATCH" in str(e), str(e)
        print(f"  client error: {msg}")
        results.append(("8. PQC-2 key substitution", ok, "rejected (pinned ML-DSA signer)" if ok else msg))
        mitm("passive")

    # summary ---------------------------------------------------------------
    banner("SUMMARY")
    all_ok = True
    for name, ok, note in results:
        all_ok &= ok
        print(f"  {G + 'PASS' if ok else R + 'FAIL'}{X}  {name:<40} {note}")
    print(f"\n  full attacker capture log: {pki / 'mitm_capture.jsonl'}")
    return all_ok


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="https://localhost:8443")
    ap.add_argument("--pki", default="demo/out")
    a = ap.parse_args()
    sys.exit(0 if run(a.proxy, Path(a.pki)) else 1)
