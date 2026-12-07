"""Convert pq-secure-channel's JSON KATs into the line format read by fw/kat_main.c.

    python3 -I harness/kat_export.py /path/to/pq-secure-channel/tests/kat > build/kat.txt

Records: NIST ACVP ML-KEM-768 keyGen (ml_kem_keygen.json), X-Wing draft vectors (xwing.json),
pqchannel session v1 vectors (pqchannel_session_v1.json; the 5-byte pqchannel key header is stripped
from server_sk / server_pk so the C side sees raw X-Wing keys).
"""
import json
import sys
from pathlib import Path

kat = Path(sys.argv[1])
out = []


def rec(kind, ident, fields, msgs=()):
    out.append(f"T {kind} {ident}")
    for k, v in fields.items():
        out.append(f"{k} {v.lower() if v else '-'}")
    for m in msgs:
        out.append("M " + " ".join(str(x) if x != "" else "-" for x in m))
    out.append("E")


for g in json.loads((kat / "ml_kem_keygen.json").read_text())["testGroups"]:
    if g["parameterSet"] != "ML-KEM-768":
        continue
    for t in g["tests"]:
        rec("mlkem_keygen", f"tcId={t['tcId']}", {"d": t["d"], "z": t["z"], "ek": t["ek"]})

for i, v in enumerate(json.loads((kat / "xwing.json").read_text())["vectors"]):
    rec("xwing", f"vector#{i}", {"sk": v["sk"], "pk": v["pk"], "eseed": v["eseed"], "ct": v["ct"], "ss": v["ss"]})

doc = json.loads((kat / "pqchannel_session_v1.json").read_text())
for v in doc["vectors"]:
    rec("session", v["name"].replace(" ", "_"),
        {"server_sk": v["server_sk"][10:], "server_pk": v["server_pk"][10:], "hello": v["hello"],
         "k_up": v["k_up"], "k_down": v["k_down"], "session_id": v["session_id"], "psk": v["psk"] or ""},
        [(m["direction"], m["counter"], m["aad"], m["payload"], m["message"]) for m in v["messages"]])

print("\n".join(out))
