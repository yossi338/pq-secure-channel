# pq-secure-channel

**Post-quantum, end-to-end encryption for any communication: web APIs, mobile apps, IoT, service-to-service and messaging. It stays secure even when TLS is terminated, inspected or broken.**

[![CI](https://github.com/yossi338/pq-secure-channel/actions/workflows/ci.yml/badge.svg)](https://github.com/yossi338/pq-secure-channel/actions/workflows/ci.yml)

[Hebrew / עברית](README.he.md) · [PQC-2 spec](docs/PROTOCOL_PQC2.md) · [IoT sessions](docs/PROTOCOL_SESSION.md) · [Key management / HSM](docs/KEY_MANAGEMENT.md) · [PQ TLS](docs/PQ_TLS.md) · [Architecture](docs/ARCHITECTURE.md) · [Slides](docs/architecture.html) · [Changelog](CHANGELOG.md)

> ⚠️ **Status: proof of concept (v0.6).** All algorithms come from vetted implementations
> (OpenSSL through [`cryptography`](https://cryptography.io); the JDK for the Java client) and are
> checked against official test vectors in CI. Since v0.3 the hybrid KEMs, the envelope format and
> the secure channel are **published standards** (X-Wing, HPKE RFC 9180, Oblivious HTTP RFC 9458,
> Binary HTTP RFC 9292), verified for interoperability against an independent implementation. The
> thin pqchannel profile on top (signed key bundle, replay/idempotency rules, client authentication)
> and the compact IoT session protocol (new in v0.4 to v0.6) have **not** had an external
> cryptographic review yet: see
> [docs/reviews/EXTERNAL_REVIEW_SCOPE.md](docs/reviews/EXTERNAL_REVIEW_SCOPE.md). Do not use in
> production before that.

`pqchannel` has two layers:

| Layer | What it gives you | Typical user |
|---|---|---|
| **Developer API**: `kem`, `sign`, `envelope`, `hpke` | NIST ML-KEM / ML-DSA with safe defaults, standard hybrid KEMs (X-Wing), HPKE envelopes, `off`/`hybrid`/`pq` switchable by config, clear errors | any application developer |
| **PQC-2 secure channel**: OHTTP gateway + `OHTTPClient` (Python) + Java client | End-to-end (client → PQ gateway) encryption over HTTPS that survives TLS termination, inspection or a compromised CA, with pinned post-quantum gateway keys and optional client authentication | teams protecting sensitive API flows |

PQC-1, the v0.2 self-designed handshake protocol, is still included for comparison and for flows that
need per-session forward secrecy (see [docs/PROTOCOL.md](docs/PROTOCOL.md)).

---

## Install

Not on PyPI yet: the first release there will be 0.6.0. Until then, install from GitHub:

```bash
pip install "pq-secure-channel @ git+https://github.com/yossi338/pq-secure-channel"            # core: kem, sign, envelope, hpke, session. Only needs `cryptography`
pip install "pq-secure-channel[client] @ git+https://github.com/yossi338/pq-secure-channel"    # + OHTTPClient (HTTP client SDK)
pip install "pq-secure-channel[gateway] @ git+https://github.com/yossi338/pq-secure-channel"   # + the PQ gateway (FastAPI / uvicorn)
```

After the PyPI release: `pip install pq-secure-channel` (same extras).

The PyPI name is **`pq-secure-channel`**; the import name is `pqchannel`. (An unrelated package
called `pqchannel` exists on PyPI. Do not install that one.)

Requirements: Python ≥ 3.10 and `cryptography` ≥ 49 (installed automatically). Java client: JDK 25+,
no other dependencies.

## Quick start (under 5 minutes)

```bash
git clone https://github.com/yossi338/pq-secure-channel.git
cd pq-secure-channel
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
python examples/quickstart.py          # KEM, signatures, envelopes
python examples/any_transport.py       # device <-> backend over a raw socket, no HTTP
pip install -e ".[mqtt-demo]" && python -m demo.iot.mqtt_demo   # IoT over a real MQTT broker
```

```python
from pqchannel import kem, sign, envelope

# Key encapsulation (FIPS 203)
keys = kem.generate_keypair()
ciphertext, secret = kem.encapsulate(keys.public_key)
assert kem.decapsulate(keys.private_key, ciphertext) == secret

# Signatures (FIPS 204)
signer = sign.generate_keypair()
sig = sign.sign(signer.private_key, b"approve order 17", context=b"orders-v1")
sign.verify(signer.public_key, b"approve order 17", sig, context=b"orders-v1")   # raises if invalid

# Envelope encryption: encrypt data to a public key
sealed = envelope.seal(keys.public_key, b"sensitive record", aad=b"record-1001")
plain = envelope.open(keys.private_key, sealed, aad=b"record-1001")
```

Keys, ciphertexts and signatures are plain `bytes` with a 5-byte self-describing header
(`b"PQ" | version | kind | scheme`). They are safe to store or send as is, and each side always
knows which algorithm to use.

## Not only the web

The core turns any message into post-quantum, end-to-end protected bytes, and you carry those bytes
over whatever transport you already use. TLS, if there is any, becomes only the outer layer.

| Where | How |
|---|---|
| Web and REST APIs | PQC-2: `OHTTPClient` (Python), Java client, PQ gateway in front of the existing service |
| Mobile apps | the app pins the backend's signing key and seals requests with `envelope` / HPKE; any HPKE library that supports X-Wing interoperates (e.g. Apple CryptoKit, Go `crypto/hpke`) |
| **IoT and MQTT** | **`session`: one PQ key exchange, then +34 bytes per message; the broker sees only ciphertext** (below) |
| Message queues, events | Kafka, RabbitMQ, SQS: messages stay encrypted at rest in the broker, not only in transit |
| gRPC, WebSocket, raw TCP | same envelopes as message bodies or frames |
| Files, backups, e-mail | `envelope.seal` a file to a recipient's public key |

See [examples/any_transport.py](examples/any_transport.py): a device and a backend exchange signed,
encrypted, replay-checked messages over a plain socket, with no HTTP at all.

### IoT: compact sessions through any broker

```python
from pqchannel import kem, session, sign

# device (provisioned with the server's public key and its own 32-byte secret)
dev, hello = session.DeviceSession.connect(server_public_key, device_id=b"meter-0042", psk=device_psk)
mqtt.publish("dev/meter-0042/hello", hello)                                  # ~1.2 KB, once
mqtt.publish("dev/meter-0042/up", dev.seal(b'{"kwh": 12.7}', aad=b"dev/meter-0042/up"))   # +34 B

# server
server = session.SessionServer(server_private_key, device_psks={b"meter-0042": device_psk})
s = server.accept(hello)
s, reading = server.open(message, aad=b"dev/meter-0042/up")
mqtt.publish("dev/meter-0042/down", s.seal(b'{"interval": 60}', aad=b"dev/meter-0042/down"))
```

Device authentication by PSK costs no extra bytes; a signature (`signing_key=` / `device_keys=`) is
also available when the server must not hold device secrets. Replays (including MQTT QoS 1
redelivery), tampering, device impersonation and hello replays are rejected; moderate reordering is
accepted. Known-answer vectors for ports to other languages: `tests/kat/pqchannel_session_v1.json`. `python -m demo.iot.mqtt_demo` runs it all against a real
broker with a spy on `#`. Spec and limits: [docs/PROTOCOL_SESSION.md](docs/PROTOCOL_SESSION.md).

**Forward secrecy (optional, one round trip):** the hello above is one-way, so whoever later steals
the server key (and the device PSK) can decrypt recorded sessions. Where the link allows one answer
from the server, start the session with an ephemeral key instead; recorded sessions then stay
confidential even if every long-term secret leaks:

```python
hs, hello = session.DeviceHandshake.start(server_public_key, device_id=b"meter-0042", psk=device_psk)  # ~2.4 KB
s = server.accept(hello); mqtt.publish("dev/meter-0042/down", s.ack)        # server answers, ~1.1 KB
dev = hs.finish(ack)                                                        # device; then seal/open as above
```

`SessionServer(..., require_forward_secrecy=True)` refuses one-way hellos. Design and properties:
[docs/PROTOCOL_SESSION.md, section 4a](docs/PROTOCOL_SESSION.md#4a-forward-secret-handshake-hello-type-0x04-optional);
vectors: `tests/kat/pqchannel_session_fs_v1.json`. Python only for now (not yet in `pqchannel-c`).

### Microcontrollers: `pqchannel-c` (prototype)

[`c/`](c/README.md) is a C99 implementation of the **device side** of the session (connect with
X-Wing / ML-KEM-768 / ML-KEM-1024 / X25519, PSK device authentication, seal, open with replay
window) for Cortex-M, RISC-V and ESP32-class microcontrollers. No heap, no stdio; only `memcpy` /
`memset`. It vendors [mlkem-native](https://github.com/pq-code-package/mlkem-native) (portable C)
and BearSSL's constant-time AES / GHASH / SHA-256 / X25519. It reproduces the session KATs byte for
byte and is tested live against the Python `SessionServer`. `make -C c test`. The same tests also run
as firmware on emulated Cortex-M4 / M3, plus a live MQTT session from the emulated device
([c/qemu/](c/qemu/README.md)).

Measured in an emulator ([bench/](bench/README.md); instruction counts are exact, times assume ~1.3
cycles per instruction on a Cortex-M4 at 168 MHz):

| Cortex-M4, `-O2` | instructions | ≈ time | peak stack |
|---|---:|---:|---:|
| connect, ML-KEM-768 | 1.14 M | ~9 ms | 17 KB |
| connect, X-Wing (hybrid) | 4.52 M | ~35 ms | 17 KB |
| seal / open, 64 B | ~50 k | <1 ms | 2.3 KB |

Linked library: **18 KB** of flash at `-Os` (X-Wing + ML-KEM-768), no static RAM. Devices with
roughly 32 KB of RAM or more fit; smaller ones can use the [edge box](docs/EDGE.md) instead. Not
externally reviewed; no side-channel evaluation on real hardware yet.

A second, independent device port lives in [`firmware/`](firmware/README.md). It shares ML-KEM
(mlkem-native) with `c/` but uses Monocypher and mbedTLS for the rest, runs in CI on emulated Arm Cortex-M4 and M3 (QEMU), and
passes the NIST ML-KEM, X-Wing and session vectors plus a live session from the emulated device through
Mosquitto to the Python server. On Cortex-M4 its hello is about 3.8 M instructions with about 15 KB peak
stack, each message about 17 k instructions, 26 KB flash in total. Two separately written implementations that
agree byte for byte on the same vectors catch mistakes that one implementation tested against itself
would miss.
The firmware harness talks to a port through [`firmware/port/pqs.h`](firmware/port/pqs.h), so `c/` can
later be run through the same emulator tests. Emulation counts instructions, not cycles or energy;
real-board numbers are next.

Envelopes are one-shot HPKE messages: they give confidentiality, integrity and sender binding via
`aad`, but no per-session forward secrecy. Rotate the receiver's KEM key regularly, and put a counter
or timestamp in `aad` when replay matters.

## Modes and configuration

The same calling code works in every mode. You switch with configuration only:

| Mode | KEM | Signature | When |
|---|---|---|---|
| `hybrid` (default) | **X-Wing** (X25519 + ML-KEM-768) or **MLKEM1024-P384** | Ed25519 + ML-DSA (both must verify) | migration period: secure if **either** algorithm holds |
| `pq` | ML-KEM only (plain FIPS 203) | ML-DSA only (plain FIPS 204, interoperable) | full post-quantum |
| `off` | DHKEM(X25519) | Ed25519 only | tests / legacy interop; logs a warning |

Every KEM is a standard HPKE KEM, and envelopes are standard HPKE (RFC 9180) messages, so the
bytes after the 5-byte header interoperate with Go `crypto/hpke`, Apple CryptoKit, pyca, the Rust
`ohttp`/`hpke` crates and the pqchannel Java client. Objects created by v0.2 (self-designed combiner)
can still be decapsulated and opened, but are never created any more.

Parameter sets: `ML-KEM-768` (default, NIST category 3) or `ML-KEM-1024`; `ML-DSA-65` (default) or
`ML-DSA-87` (category 5, as required by CNSA 2.0).

Resolution order (first match wins):

1. function arguments: `kem.generate_keypair(mode="pq", param="ML-KEM-1024")`
2. environment: `PQC_MODE`, `PQC_KEM`, `PQC_SIG`
3. config file: path in `PQC_CONFIG`, else `./pqc.toml` or `./pqc.json` (see [`config/`](config/))
4. defaults: `hybrid`, `ML-KEM-768`, `ML-DSA-65`

```bash
PQC_MODE=pq PQC_KEM=ML-KEM-1024 PQC_SIG=ML-DSA-87 python examples/quickstart.py
PQC_CONFIG=config/pqc.toml python your_app.py
pqchannel info            # prints the effective settings and the size table
```

The mode is chosen when keys are **generated**. Existing keys keep their scheme, and
`encapsulate`, `decapsulate`, `verify` and `open` read it from the key, so mixed fleets keep working during a migration.

## Errors

All exceptions derive from `pqchannel.PQCError`. Messages never contain key material or plaintext.

| Exception | Raised when |
|---|---|
| `ConfigurationError` | unknown mode or parameter set, unreadable or invalid config file |
| `InvalidKeyError` | wrong object kind (for example a private key passed as a public key), unknown scheme, malformed or invalid key, key/ciphertext scheme mismatch |
| `SizeMismatchError` (subclass of `InvalidKeyError`) | wrong length for the scheme (truncated, padded) |
| `InvalidSignatureError` | signature does not verify (hybrid: either part fails) |
| `DecryptionError` | envelope or record authentication failed (modified data, wrong key, wrong `aad`) |
| `DuplicateRequestError` (subclass of `ReplayError`) | PQC-2: the gateway already processed this request id and did not run it again |
| `HandshakeError`, `IntegrityError`, `ReplayError`, `SessionExpiredError` | PQC-1 channel errors |

## Sizes (bytes, without the 5-byte header)

| Type | Scheme | Mode | Public key | Private key (seed form) | Ciphertext / signature |
|---|---|---|---:|---:|---:|
| KEM | DHKEM(X25519) | off | 32 | 32 | 32 |
| KEM | ML-KEM-768 | pq | 1,184 | 64 | 1,088 |
| KEM | ML-KEM-1024 | pq | 1,568 | 64 | 1,568 |
| KEM | X-Wing (X25519 + ML-KEM-768) | hybrid | 1,216 | 32 | 1,120 |
| KEM | MLKEM1024-P384 | hybrid | 1,665 | 112 | 1,665 |
| Signature | Ed25519 | off | 32 | 32 | 64 |
| Signature | ML-DSA-65 | pq | 1,952 | 32 | 3,309 |
| Signature | ML-DSA-87 | pq | 2,592 | 32 | 4,627 |
| Signature | Ed25519+ML-DSA-65 | hybrid | 1,984 | 64 | 3,373 |
| Signature | Ed25519+ML-DSA-87 | hybrid | 2,624 | 64 | 4,691 |

Shared secret: 32 bytes. Envelope overhead: header + KEM ciphertext + 16-byte tag
(for example 1,141 bytes with X-Wing). Plan database columns, headers and buffers accordingly:
a hybrid ML-DSA-65 signature is about 50× an Ed25519 signature.

## Performance

`python benchmarks/bench.py`. Median of 200 runs in microseconds (Python 3.13, cryptography 50, x86_64 Linux cloud VM).
Your numbers will differ, so run it on your hardware.

| KEM scheme | keygen | encapsulate | decapsulate | envelope seal 1 KiB | envelope open 1 KiB |
|---|---:|---:|---:|---:|---:|
| DHKEM-X25519 | 41 | 63 | 63 | 78 | 79 |
| ML-KEM-768 | 107 | 34 | 98 | 49 | 116 |
| ML-KEM-1024 | 147 | 47 | 135 | 63 | 153 |
| X-Wing | 137 | 92 | 158 | 111 | 178 |
| MLKEM1024-P384 | 513 | 438 | 642 | 467 | 666 |

| Signature scheme | keygen | sign 1 KiB | verify 1 KiB |
|---|---:|---:|---:|
| Ed25519 | 41 | 57 | 92 |
| ML-DSA-65 | 174 | 788 | 146 |
| ML-DSA-87 | 227 | 878 | 226 |
| Ed25519+ML-DSA-65 | 200 | 784 | 242 |
| Ed25519+ML-DSA-87 | 260 | 947 | 320 |

The only dependency is `cryptography`, which ships prebuilt wheels with OpenSSL, so nothing needs compiling.

## Standards and testing

| Standard | Used for | Verified by |
|---|---|---|
| NIST FIPS 203 (ML-KEM) | KEM | ACVP **keyGen** KATs (768/1024, 50 vectors) and **encapsulation-key check** KATs (20 vectors) |
| NIST FIPS 204 (ML-DSA) | signatures | ACVP **keyGen** KATs (65/87, 50 vectors) and **sigVer** KATs (pure, with context, 30 vectors) |
| RFC 7748 (X25519), RFC 8032 (Ed25519) | classical half of hybrid | RFC test vectors |
| RFC 9180 HPKE | envelopes, PQC-2 | official RFC 9180 vectors (8 suites incl. exports) + byte-for-byte cross-checks with pyca's HPKE for every KEM/AEAD |
| X-Wing (draft-connolly-cfrg-xwing-kem), MLKEM1024-P384 (draft-ietf-hpke-pq) | hybrid KEMs | X-Wing vectors; both cross-checked against pyca's HPKE |
| RFC 9458 OHTTP, RFC 9292 BHTTP | PQC-2 channel | RFC 9292 example; interop with the reference Rust `ohttp` crate (independent HPKE, no OpenSSL) both ways; Java client ↔ Python gateway |

Vectors live in [`tests/kat/`](tests/kat/) with their source URL (NIST ACVP-Server). Known gaps, which come from what the
library can do: ML-KEM encapsulation and decapsulation KATs and ML-DSA deterministic signing KATs cannot be run,
because the library doesn't expose derandomized encapsulation or expanded-key import. These paths are covered by
key-generation KATs plus round-trip tests.

Other tests (over 430 in total, `pytest -q`) cover:
- single-bit flips in every part of ciphertexts, signatures and envelopes
- truncated, padded, empty and wrong-type inputs
- cross-scheme misuse and hybrid-signature stripping
- every mode and parameter set
- the configuration resolution order and invalid configuration
- the same calling code working in all three modes
- the secure-channel attack scenarios, for PQC-1 and PQC-2 (replay, duplicate request ids, stale
  requests, tampering, forged responses, key substitution, client-signature cut-and-paste, header
  spoofing, 32 concurrent requests on one client)

CI runs all of this on Python 3.10–3.13 and on the minimum `cryptography` (49.0.0), plus the quick
start, the local demo, the Docker demo, the Rust interop tests and the Java client (self-test and live
interop against the Python gateway).

## The PQC-2 secure channel (Oblivious HTTP + X-Wing)

TLS protects data only between two TLS endpoints. In an enterprise, TLS is opened in many places:
load balancers, WAFs and TLS-inspection appliances, CDNs, a stolen certificate key, a compromised CA.
There is also **harvest-now-decrypt-later**: traffic recorded today could be decrypted by a future
quantum computer.

PQC-2 encrypts each HTTP request to the gateway's post-quantum key, independently of TLS:

```
 Client ──TLS──►  [ MITM / LB / WAF ]  ──TLS──►  PQ Gateway ──► existing backend
   │               sees ciphertext only           │     (plaintext only inside the
   └── OHTTP (RFC 9458): X-Wing HPKE, AES-256-GCM ─┘      backend's trust boundary)
       gateway keys signed with Ed25519+ML-DSA-65, pinned by the client
```

- **Standards only on the wire:** HPKE with X-Wing, Oblivious HTTP, Binary HTTP. Any conforming
  implementation can talk to the gateway; CI proves it with the reference Rust `ohttp` crate.
- **Pinned post-quantum gateway identity:** the gateway's short-lived keys come in a bundle signed by a
  long-term hybrid signer. Clients pin the signer's fingerprint, so an attacker who fully controls TLS
  still cannot substitute keys. The signer key can stay offline or in an HSM.
- **Stateless:** no handshake and no sessions. One client can be shared by many threads, and gateways
  scale horizontally.
- **Replay and double-execution protection:** captured requests cannot be replayed with effect, and a
  retry can never execute a POST twice (request ids). Rejections are returned inside the encrypted,
  authenticated response, so they cannot be forged.
- **Optional client authentication** with hybrid signatures bound to the encrypted request, plus
  per-client path allowlists.
- **Forward secrecy:** full for responses; for requests it is bounded by the gateway key lifetime
  (rotate daily). PQC-1 remains available where per-session forward secrecy is required.

Full specification: [docs/PROTOCOL_PQC2.md](docs/PROTOCOL_PQC2.md).

### Demo: "even if TLS is opened, the communication is not broken"

```bash
python -m demo.run_local                                  # four processes on this machine
docker compose run --build --rm client && docker compose down -v   # five containers on one host
```

The client is configured to **trust the attacker's CA**, so TLS gives no protection at all.

| # | Scenario | Result |
|---|---|---|
| 0 | Ordinary HTTPS API call through the attacker | ❌ attacker reads name, national ID, card details |
| 1–4 | PQC-1: eavesdrop, replay, bit-flip, impersonation | ✅ ciphertext only / 409 / rejected / fingerprint mismatch |
| 5 | Same call over PQC-2 | ✅ attacker sees only X-Wing encapsulations and AEAD ciphertext |
| 6 | Attacker replays a captured encrypted **POST** | ✅ not executed (order numbering proves it) |
| 7 | Attacker flips one bit of an encrypted request | ✅ rejected |
| 8 | Attacker serves its own gateway keys | ✅ rejected: signer fingerprint mismatch |

### Server: PQ gateway in front of an existing service (no code changes)

```bash
pqchannel signer-keygen --out signer.json                # once; prints the fingerprint clients pin
pqchannel ohttp-rotate --signer signer.json \
    --keyring gateway_keys.json --out gateway_bundle.bin  # daily: fresh X-Wing key + signed bundle
pqchannel ohttp-serve --keyring gateway_keys.json --bundle gateway_bundle.bin \
    --upstream http://internal-api:8080 --allow-prefix /api/ \
    --tls-cert cert.pem --tls-key key.pem --host 0.0.0.0 --port 9443
```

The gateway reloads rotated keys without a restart. It also enforces request size limits, a per-IP
rate limit, an upstream path/method allowlist with `..` normalisation, drops client-supplied
`X-Forwarded-*`/`x-pqc-*` headers, never shares cookies between users and returns generic errors.
Keys and signer handling, HSM/KMS integration and rotation: [docs/KEY_MANAGEMENT.md](docs/KEY_MANAGEMENT.md).

Client authentication:

```bash
pqchannel client-keygen --out billing.json                                   # client side
pqchannel clients-add --clients clients.json --id billing --pub billing.pub.json --allow-prefix /api/orders/
pqchannel ohttp-serve ... --clients clients.json                            # gateway side
```

With `--clients`, every request must be signed by a registered client (add `--allow-unsigned` to also
accept anonymous requests, which then get only the gateway-wide `--allow-prefix` limits). The gateways
listen on 127.0.0.1 by default; pass `--host 0.0.0.0` to expose them, and `--trusted-proxy CIDR` when a
reverse proxy sits in front, so rate limits apply per client instead of per proxy.

### Client: Python

```python
from pqchannel import OHTTPClient

with OHTTPClient("https://api.example.com", signer_fingerprint="6da5b50f35...") as c:
    r = c.get("/api/accounts/1001")
    c.post("/api/orders", json={"account_id": "1001", "amount": 950})
```

Add `client_id="billing", client_key=...` for client authentication. CLI:
`pqchannel ohttp-request --url ... --fingerprint ... --path /api/accounts/1001`.

### Client: Java (JDK 25+, no dependencies)

```java
import dev.pqchannel.OhttpClient;

OhttpClient c = OhttpClient.builder("https://api.example.com", "6da5b50f35...")
        .clientAuth("billing", Path.of("billing.json"))      // optional
        .build();
OhttpClient.Response r = c.send("GET", "/api/accounts/1001", Map.of(), null);
```

Build: `cd clients/java && mvn package` (or plain `javac`). Uses only JDK crypto: ML-KEM, ML-DSA,
X25519, Ed25519, SHA3, AES-GCM, ChaCha20-Poly1305. See [clients/java/README.md](clients/java/README.md).

### Also: hybrid PQ TLS on every hop

PQC-2 is defense in depth for flows that cross TLS terminators you do not trust to read the data. For
everything else, turn on `X25519MLKEM768` in TLS (OpenSSL 3.5+, nginx, HAProxy, Envoy, cloud load
balancers) and check each hop with `pqchannel tls-check host:443`. Guide: [docs/PQ_TLS.md](docs/PQ_TLS.md).

## Fleet tools (prototypes)

Four tools for running post-quantum protection across a fleet. Overview and a five-minute tour:
[docs/DIFFERENTIATORS.md](docs/DIFFERENTIATORS.md). Not externally reviewed yet.

| Command | What it does |
|---|---|
| `pqchannel exposure scan flows.toml --format html` | Exposure map: where TLS is terminated by an intermediary, which hops lack PQ TLS, what is already end-to-end protected, and what to fix ([spec](docs/EXPOSURE.md)) |
| `pqchannel edge wrap` / `edge unwrap` | Edge box: protect a legacy TCP device (MQTT, Modbus/TCP) without changing its firmware ([spec](docs/EDGE.md)) |
| `pqchannel fleet switch --mode pq --drill` | Signed fleet-wide algorithm switch with on-device self-test and a signed drill report ([spec](docs/FLEET.md)) |
| `pqchannel receipts verify`, `ohttp-serve --receipts-log` | Hash-chained, ML-DSA-signed receipts for every request; content is never stored ([spec](docs/RECEIPTS.md)) |

## Repository layout

```
src/pqchannel/   kem.py sign.py envelope.py hpke.py config.py errors.py info.py   developer API
                 ohttp.py bhttp.py pqc2.py ohttp_gateway.py ohttp_client.py        PQC-2 channel
                 signers.py tlscheck.py cli.py                                     key management, tools
                 exposure.py edge.py fleet.py receipts.py (+ *_cli.py)             fleet tools (prototypes)
                 crypto.py protocol.py server.py client.py keys.py                 PQC-1 (v0.2, legacy)
clients/java/    Java client (dev.pqchannel), SelfTest + InteropTest
interop/         rust-ohttp: harness around the reference Rust OHTTP implementation
tests/           SDK, KAT (tests/kat/ = NIST, RFC 9180, X-Wing vectors), PQC-1, PQC-2, interop
deploy/tls/      nginx example with hybrid PQ TLS
scripts/         interop_java.sh, hsm_sign_example.py
demo/            sample backend, MITM attacker, scenarios (PQC-1 and PQC-2), demo PKI, local runner
docs/            PROTOCOL_PQC2.md, PROTOCOL_SESSION.md, KEY_MANAGEMENT.md, PQ_TLS.md, PROTOCOL.md (PQC-1),
                 ARCHITECTURE.md, architecture.html, reviews/   (Hebrew copies in docs/he/)
```

## Limitations

- **No external review yet** of the pqchannel profile (signed bundle, freshness rules, client auth)
  or of the HPKE glue code. Scope and questions: [docs/reviews/EXTERNAL_REVIEW_SCOPE.md](docs/reviews/EXTERNAL_REVIEW_SCOPE.md).
  No FIPS 140-3 validated module (that depends on the OpenSSL build / JDK used).
- **Replay cache per node:** for several gateway nodes, share the replay/request-id cache (e.g. Redis)
  or route a client to one node.
- **HSM integration is an interface, not a tested product integration:** `--signer-cmd` works and is
  tested with a software helper; the PKCS#11 helper in `scripts/` is an outline that has not run
  against hardware.
- **Request-side forward secrecy** depends on gateway key lifetime (see above).
- **IoT sessions are new (v0.4 to v0.6) and unreviewed.** The default handshake is one-pass (the
  device sends one hello), so there is **no forward secrecy against later theft of the server's KEM
  private key**: whoever steals it can decrypt recorded sessions that used it. Rotate the server key
  and keep it in an HSM / KMS, or use the forward-secret handshake (`DeviceHandshake`, one round
  trip, Python only so far). Details: [docs/PROTOCOL_SESSION.md](docs/PROTOCOL_SESSION.md#8-limits).
- **IoT sessions:** server side in Python; device side in Python and C (`c/`, prototype, one-way
  hello only), not yet measured on a real board.
- **Clients:** Python and Java. .NET, Node, Go, Swift and Kotlin can use any OHTTP + X-Wing HPKE
  library plus the small bundle format; no SDK yet.
- **TLS still matters:** PQC-2 is not a replacement for hybrid PQ TLS.

## How this project is built

Most of the code, tests and documentation in this repository were written with an AI assistant
(Anthropic's Claude), directed and reviewed by the maintainers; commits made that way name Claude as
author or co-author. The safeguards are the same for every change, whoever wrote it: no home-made
primitives, official test vectors, interoperability tests against independent implementations,
fuzzing, sanitizers and CI on every pull request ([CONTRIBUTING.md](CONTRIBUTING.md)). None of that
replaces an independent cryptographic review, which is one more reason not to use this in
production before one ([docs/reviews/EXTERNAL_REVIEW_SCOPE.md](docs/reviews/EXTERNAL_REVIEW_SCOPE.md)).

## Security

Please report vulnerabilities privately: see [SECURITY.md](SECURITY.md). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache License 2.0](LICENSE). Versions up to and including 0.3.0 were released under MIT.
