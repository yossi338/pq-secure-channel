# Fleet tools: exposure map, edge box, algorithm switch, signed receipts

> **Status: prototypes (unreleased).** They work end to end and are tested, but like the rest of the
> project they have **not** been externally reviewed. Do not rely on them in production yet.

The core of `pqchannel` encrypts and decrypts. These four tools are about running post-quantum
protection across a **fleet** of devices and services: finding what is exposed, protecting devices
that can never be updated, proving that the fleet can change algorithms, and proving later what was
received.

| Tool | Command | What it gives you | Spec |
|---|---|---|---|
| Exposure map | `pqchannel exposure` | For every data flow: where TLS is terminated by an intermediary, which hops lack hybrid PQ TLS (harvest-now-decrypt-later), what is already protected end to end, and what to do about it. Text, JSON or a self-contained HTML report; exit code 2 if anything is exposed (CI-friendly). | [EXPOSURE.md](EXPOSURE.md) |
| Edge box | `pqchannel edge` | `wrap` next to a legacy TCP device (MQTT, Modbus/TCP, ...) and `unwrap` next to the backend. Every connection is tunnelled over a `pqchannel.session` (one hello, then 34 bytes per frame), with authenticated end-of-stream, device authentication (required by default) and replay protection. No firmware change on the device. | [EDGE.md](EDGE.md) |
| Fleet algorithm switch | `pqchannel fleet` | A signed policy (mode / ML-KEM / ML-DSA per fleet, with serials that block rollback and replay), a device agent that self-tests the new settings before committing them, and a signed drill report: how many devices switched, failed or never answered. | [FLEET.md](FLEET.md) |
| Signed receipts | `pqchannel receipts`, `ohttp-serve --receipts-log` | A hash-chained JSON Lines log of hybrid ML-DSA-signed receipts (digest only, never content). The gateway returns the full signed record (`pq-receipt-record`) inside the encrypted response, so the client holds its own proof. Signed checkpoints let you anchor the head elsewhere. | [RECEIPTS.md](RECEIPTS.md) |

## Five-minute tour

```bash
# 1. Exposure map: where is the data visible today?
pqchannel exposure init flows.toml            # 4 example flows; edit them to match your system
pqchannel exposure scan flows.toml --format html --out exposure.html

# 2. Edge box: protect a legacy device without touching it
python examples/edge_demo.py                  # device -> wrap -> (untrusted) -> unwrap -> upstream, one process

# 3. Fleet drill: switch 50 simulated devices to pure PQ and get a signed report
pqchannel signer-keygen --out cp.json
pqchannel fleet switch --fleet meters --mode pq --kem ML-KEM-1024 --sig ML-DSA-87 --drill \
    --simulate 50 --failure-rate 0.05 --signer cp.json --out-dir drill/
pqchannel fleet verify-drill --drill drill/drill.json --pin cp.pub.json

# 4. Signed receipts on the PQC-2 gateway
pqchannel ohttp-serve --keyring gk.json --bundle gb.bin --upstream http://127.0.0.1:8080 \
    --receipts-log receipts.jsonl --signer signer.json
pqchannel receipts verify --log receipts.jsonl --pin signer.pub.json
```

## Shared design rules

- Only `cryptography` is needed; no new runtime dependencies.
- Every signature has its own context string (`pqchannel fleet policy v1`, `pqchannel fleet report v1`,
  `pqchannel fleet drill v1`, `pqchannel receipt v1`), so a signature made for one purpose is never valid
  for another.
- Signing keys come from the existing signer options (`--signer`, `--signer-env`, `--signer-cmd` +
  `--signer-pub` for an HSM / KMS), the same way as gateway key bundles.
- Errors and logs never contain key material or payload content. HTML reports escape all input.

## Limitations shared by all four

Each spec lists its own limitations. In common: not externally reviewed; formats may still change
before a release; the fleet and receipt formats are canonical JSON produced by Python, so a
non-Python implementation needs an RFC 8785 (JCS) compatible encoder.
