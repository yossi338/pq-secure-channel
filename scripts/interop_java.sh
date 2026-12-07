#!/usr/bin/env bash
# Java client <-> Python PQC-2 gateway, live over HTTP, with client authentication.
#   scripts/interop_java.sh            (needs: pip install -e ".[all]",  JDK 25 on PATH or $JAVA)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
JAVA="${JAVA:-java}"
JAVAC="${JAVAC:-javac}"
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT

cd "$WORK"
pqchannel signer-keygen --out signer.json >/dev/null
pqchannel ohttp-rotate --signer signer.json --keyring keys.json --out bundle.bin >/dev/null
pqchannel client-keygen --out billing.json >/dev/null
pqchannel clients-add --clients clients.json --id billing --pub billing.pub.json --allow-prefix /api/ >/dev/null
FP=$(python -c "import json;print(json.load(open('signer.pub.json'))['fingerprint'])")

(cd "$ROOT" && python -m uvicorn demo.backend_app:app --port 18001 --log-level warning) &
pqchannel ohttp-serve --keyring keys.json --bundle bundle.bin --upstream http://127.0.0.1:18001 \
  --clients clients.json --allow-unsigned --host 127.0.0.1 --port 19444 >gateway.log 2>&1 &
for _ in $(seq 50); do curl -sf http://127.0.0.1:19444/healthz >/dev/null && break; sleep 0.2; done

mkdir -p out
"$JAVAC" -d out $(find "$ROOT/clients/java/src" -name '*.java')
"$JAVA" -cp out dev.pqchannel.InteropTest http://127.0.0.1:19444 "$FP" billing billing.json
echo "--- gateway log ---"; tail -5 gateway.log
