# Changelog

Development before the first public release (0.1 to 0.5) was squashed into a single commit when the
repository was published; the entries below record what each of those versions changed. From the
public release on, every change lands as its own commit in a pull request, with CI.

## Unreleased

- **Fleet tools and receipts hardening** (security review, medium findings 5 and 6):
  - Fleet signer rotation and revocation: devices accept several pinned keys (`--pin` repeatable), and
    a policy may carry `signers`, which replaces the device's trusted keys from then on (kept in the
    state file). Policies without it are unchanged.
  - Policy serials are capped at 2^53 - 1, and a device rejects a policy that skips more than
    `max_serial_step` (default 1,000,000) ahead (`serial_jump`), so one bad policy cannot block all
    later ones.
  - The device agent refuses a state file that group or others can write (POSIX).
  - Receipts: when the upstream ran but no receipt could be issued, the inner 503 now carries
    `pq-upstream-status`, and the Python client raises `ReceiptUnavailableError` instead of returning a
    503, so callers do not resend a non-idempotent request. `ohttp-serve` warns when the receipt key
    is a file on the gateway host.
- **OHTTP gateway hardening** (security review, three medium findings):
  - Replay entries are written only after the timestamp, request id and client signature are checked,
    and anonymous requests have their own cache (`anon_replay`). Before, anyone who knew the gateway
    public key could fill the single fail-closed cache and block authenticated clients.
  - `trusted_proxies` / `--trusted-proxy CIDR` (both gateways): behind a reverse proxy the rate limit
    and logs use the right-most untrusted `X-Forwarded-For` hop instead of the proxy's address.
    Without it the header is ignored, as before.
  - With a client registry, client authentication is now **required by default**
    (`require_client_auth=None` means "yes if clients are registered"), so unsigned requests cannot
    bypass per-client path limits. Opt out with `require_client_auth=False` / `--allow-unsigned`.
  - `pqchannel serve` and `ohttp-serve` listen on 127.0.0.1 by default (was 0.0.0.0); pass
    `--host 0.0.0.0` to expose them. docker-compose updated.
- **Session: unauthenticated hellos can no longer evict authenticated sessions** (security review,
  medium). On a server that accepts unauthenticated hellos (`require_device_auth=False`), a flood of
  hellos with ever-new claimed device ids used to push authenticated devices out of a full server
  (oldest-first eviction). Now an unauthenticated hello only displaces another unauthenticated session,
  and is refused with the new `SessionLimitError` when the server is full of authenticated ones. New
  `max_unauthenticated_sessions` caps all unauthenticated sessions together (default `max_sessions`;
  0 refuses them). Wire format unchanged.
- **Forward-secret session handshake (optional)** (`session.DeviceHandshake`, docs/PROTOCOL_SESSION.md
  section 4a): the device adds an ephemeral KEM public key to the hello (type 0x04); the server answers
  with an ack (type 0x05) that encapsulates to it under HPKE `mode_psk`, with a PSK only the holder of
  the server key can derive. Session keys come from that second exchange, so recorded sessions stay
  confidential even if the server key and the device PSK leak later; the ack also authenticates the
  server explicitly. One round trip; X-Wing hello ~2.4 KB, ack ~1.1 KB. One-way hellos (type 0x01) and
  their vectors are unchanged; `SessionServer(require_forward_secrecy=True)` refuses them. New vectors
  `tests/kat/pqchannel_session_fs_v1.json` with a spec-only re-derivation test; fuzzing of the new hello
  and the ack. Python only; not yet in `pqchannel-c`.
- **`pqchannel-c` on QEMU** (`c/qemu/`): the C tests (KAT + unit) run as bare-metal firmware on
  emulated Cortex-M4 and Cortex-M3, and a live session runs from the emulated device over UART and
  MQTT (Mosquitto) to the Python `SessionServer`, with a broker spy and an impostor test. New CI job.
  Complements the independent port in `firmware/` (#4), which uses the same QEMU boards. A unit test assumed 64-bit `size_t`; its
  expectation for a `SIZE_MAX`-byte message is now platform-dependent (the library was correct).

## 0.6.0 - session hardening (first PyPI release)

### Device emulation
- `firmware/`: reference C port of the session's device side (X-Wing, HPKE mode_psk, AES-256-GCM,
  replay window; no heap) with a harness that runs it on an emulated Cortex-M4 and M3 (QEMU):
  NIST ML-KEM-768 keyGen, X-Wing and session KATs (50/50), instruction counts and stack per operation,
  flash/RAM size, and a live session device -> Mosquitto -> Python `SessionServer` (+ impostor run).
  Third-party sources fetched at pinned, commit-checked versions (`firmware/fetch_deps.sh`). New CI job.

### Security fixes in the IoT session (internal review findings; wire format changed)
- **Session id squatting:** the session id in message headers is now derived from the key exchange
  (`Export("pqchannel session id")`) instead of chosen by the device and sent in clear, so another
  device can no longer register a victim's id first and block its hello.
- **Eviction flood:** `max_sessions_per_device` (default 8) caps the sessions one device can hold; a
  device that floods drops only its own oldest sessions. Unauthenticated hellos have their own bucket.
- **Device-id enumeration:** all hello authentication failures raise the same
  `DecryptionError("hello rejected")`, and unknown devices cost the same work as known ones.
- **Unbounded replay memory:** `max_recent_hellos` bounds the accepted-hello cache.
- **Key rotation:** the hello carries a 4-byte `key_id`; `SessionServer` accepts a list of private
  keys (current and next).
- Classical-only (X25519) session keys are refused unless `allow_classical=True`.
- Hello layout: `nonce(8)` replaces the device-chosen `session_id`, plus `key_id(4)` after `auth`
  (hello is 4 bytes larger). Session KAT vectors regenerated (`hello_nonce`, `key_id`,
  `session_id` = derived). C ports must follow `docs/PROTOCOL_SESSION.md`.

- **`pqchannel-c` (prototype)**: C99 device side of session v1 for microcontrollers (`c/`): connect
  (X-Wing, ML-KEM-768, ML-KEM-1024, DHKEM-X25519; PSK device authentication), seal, open with replay
  window; no heap or stdio; vendors mlkem-native v2.1.0 (portable C) and BearSSL (constant-time AES,
  GHASH, SHA-256, X25519). Reproduces the session KATs byte for byte; new device KATs with a recorded
  RNG stream (`c/tests/kat/device_hello_v1.json`); live interop tests against the Python
  `SessionServer`; sanitizer build; freestanding Cortex-M4 build. Not externally reviewed.
- **Benchmarks** (`bench/`): Python package costs, and the C SDK on emulated Cortex-M4 and RV32IMC
  (Unicorn): exact instruction counts, peak stack, linked code size, with emulated outputs
  cross-checked against host builds and the Python server. `python bench/run_all.py [--quick]`.
- CI job `pqchannel-c`: C KATs + interop, ASan/UBSan, Cortex-M4 build, benchmark smoke run.
- README: install from GitHub until the first PyPI release; CI badge; test count updated; the IoT
  session's missing forward secrecy against server-key theft is stated in Limitations (EN/HE).
- Project metadata names "The pq-secure-channel authors" instead of an individual.

### Fleet tools (prototypes)

Four tools for running post-quantum protection across a fleet. Overview: `docs/DIFFERENTIATORS.md`.
All are prototypes and not externally reviewed.

- **Exposure map** (`pqchannel exposure init|scan`, `pqchannel.exposure`): describe your data flows
  hop by hop; get per-flow status (protected end to end, exposed at an intermediary, harvest-now-
  decrypt-later risk, transport OK, unknown), severity by data class and retention, and concrete
  recommendations. Text / JSON / self-contained HTML; exit code 2 when anything is exposed.
  `tlscheck` gained a non-printing `probe()` (used by `scan --probe`); `tls-check` output is unchanged.
  Spec: `docs/EXPOSURE.md`.
- **Edge box** (`pqchannel edge keygen|device-keygen|wrap|unwrap`, `pqchannel.edge`): tunnel a legacy
  TCP device's connections over `pqchannel.session` without changing its firmware. Authenticated
  end-of-stream (truncation is detected), device authentication required by default
  (`--allow-unauthenticated-devices` to opt out), replay protection for recorded tunnels (seen-id
  cache, start-time check, optional persistent `--replay-cache`), connection / idle limits.
  Demo: `examples/edge_demo.py`. Spec: `docs/EDGE.md`.
- **Fleet algorithm switch** (`pqchannel fleet policy|apply|report|switch|verify-drill`,
  `pqchannel.fleet`): signed fleet policy with rollback / replay protection and downgrade warnings,
  a device agent that self-tests KEM, envelope, signature and session round trips before committing,
  and a signed drill report (JSON + HTML). Spec: `docs/FLEET.md`.
- **Signed receipts** (`pqchannel receipts verify|show|checkpoint|verify-one`, `pqchannel.receipts`):
  hash-chained, signed receipts that store a digest, never content; signed checkpoints for anchoring
  the head. The PQC-2 gateway can issue one per request (`ohttp-serve --receipts-log FILE` with a
  signer option; `--receipts-fail-open`, `--receipts-no-fsync`) and returns `pq-receipt` (short
  reference) and `pq-receipt-record` (the full signed record, which is what proves something to a
  third party) inside the encrypted response. Verification requires byte-exact canonical records.
  Default gateway behaviour is unchanged. Spec: `docs/RECEIPTS.md`.

## 0.5.0 - compact device authentication, test vectors, fuzzing

### New
- **PSK device authentication for IoT sessions** (`psk=` on the device, `device_psks=` on the
  server): a per-device 32-byte secret enters the HPKE key schedule (RFC 9180 `mode_psk`). Device
  authentication now costs no extra bytes: an authenticated hello is ~1.2 KB instead of ~4.5 KB with
  a signature. Both methods can be combined; lookups can be functions (database / KMS).
- `hpke`: RFC 9180 `mode_psk` (`psk=`, `psk_id=` on `setup_sender` / `setup_recipient`), checked
  against the official RFC 9180 PSK vectors.
- **Session known-answer vectors** `tests/kat/pqchannel_session_v1.json` (6 vectors) and a
  spec-only re-derivation test, as the reference for ports (C for microcontrollers, Java, Rust).
- **Fuzzing** (`tests/test_fuzz.py`, Hypothesis) of every parser: session hello and messages, OHTTP
  request / response / key config, BHTTP, keys, envelopes, signatures. Quick run on every push;
  5,000 inputs per target in the nightly `fuzz` workflow. No crashes found.
- `DeviceSession.connect(timestamp=<int>)` for devices with their own clock source.

### Changed
- Session wire format: one `auth` byte after `kem_scheme` in the hello (0.4.0 was never published).
- The MQTT demo authenticates the device by PSK (hello 1,167 B).

## 0.4.0 - compact sessions for IoT and messaging

### New
- **`pqchannel.session`**: one post-quantum key exchange per session (HPKE with X-Wing; ~1.2 KB
  hello, +3.4 KB if the device signs it), then **34 bytes per message**. Works over any transport:
  MQTT, CoAP, LoRaWAN, BLE, queues, WebSocket, TCP/UDP. Both directions (readings up, commands down),
  optional device authentication against a list of known devices, a 64-message replay window that
  tolerates reordering and rejects MQTT QoS 1 redelivery, hello timestamps and one-time acceptance.
  Spec: `docs/PROTOCOL_SESSION.md`.
- **MQTT demo** (`python -m demo.iot.mqtt_demo`, extra `[mqtt-demo]`): device, server and a real
  broker; a spy on `#` sees only ciphertext; replay, tampering, device impersonation and hello replay
  are all rejected. Runs in CI.

## 0.3.1 - ready for public release (not published separately; included in 0.4.0)

### Packaging
- Published on PyPI as **`pq-secure-channel`** (import name stays `pqchannel`; the PyPI name
  `pqchannel` belongs to an unrelated project).
- The core now depends only on `cryptography`. HTTP pieces are optional extras:
  `[client]` (httpx), `[gateway]` (FastAPI, uvicorn, httpx), `[all]`, `[dev]`.
  `pqchannel.OHTTPClient` / `PQClient` load on first use and explain which extra is missing.
- Release workflow (`.github/workflows/release.yml`): a `v*` tag builds, checks and publishes to
  PyPI with trusted publishing (no API token stored in the repo) and creates a GitHub Release.

### Licence and project files
- Licence changed from MIT to **Apache-2.0** (adds an explicit patent grant). Added `NOTICE`.
- Added `SECURITY.md` (private vulnerability reporting) and `CONTRIBUTING.md`.

### Documentation and examples
- New `examples/any_transport.py`: end-to-end PQ messages between a device and a backend over a
  raw socket, with no HTTP. README "Not only the web" section: mobile, IoT/MQTT, queues, gRPC, files.
- Demo backend and examples use a neutral accounts/orders domain.

## 0.3.0 - standards instead of self-designed cryptography

Implements the "next steps" from the v0.2 reviews (`docs/reviews/`).

### Replaced our own designs with standards
- **Hybrid KEM:** the self-designed "X-Wing style" combiner is replaced by real **X-Wing**
  (`MLKEM768-X25519`, HPKE 0x647A) for ML-KEM-768 and **MLKEM1024-P384** (0x0051) for ML-KEM-1024.
  `off` mode is now DHKEM(X25519). All are byte-compatible with pyca's HPKE and other HPKE libraries.
- **Envelopes** are now standard **HPKE (RFC 9180)** single-shot messages (kind 0x08).
- **New secure channel PQC-2 = Oblivious HTTP (RFC 9458) + Binary HTTP (RFC 9292) + X-Wing HPKE**,
  replacing the PQC-1 handshake/record layer as the recommended channel. PQC-1 stays as legacy.
- New `pqchannel.hpke`: RFC 9180 key schedule (with `Export`, which pyca does not expose) on top of
  pyca primitives; verified with RFC 9180 vectors, X-Wing vectors, pyca cross-checks and the Rust
  `ohttp` crate.

### New
- **Java client** (`clients/java`, JDK 25, no dependencies), tested live against the Python gateway in CI.
- **Signed, pinned gateway keys:** key bundles signed with Ed25519 + ML-DSA-65; key rotation
  (`ohttp-rotate`) with automatic gateway reload.
- **Client authentication** (hybrid signatures bound to the HPKE encapsulation, per-client path allowlist).
- **Key management:** `Signer` interface with file, environment/secret-manager and external-command
  (HSM/KMS) signers; the gateway never holds the long-term key. `docs/KEY_MANAGEMENT.md`.
- **Hybrid PQ TLS:** `pqchannel tls-check`, nginx example, rollout guide `docs/PQ_TLS.md`.
- **External review package:** `docs/reviews/EXTERNAL_REVIEW_SCOPE.md`.
- Demo: four new PQC-2 attack scenarios (eavesdrop, replay of a POST, bit-flip, key substitution).

### Fixed (v0.2 review findings, by design of PQC-2)
- Forged "session expired" could make a POST execute twice → request ids + authenticated errors.
- Shared client failed under concurrency (13/32) → stateless requests (32/32 in tests).
- Hand-copied server identity key on the gateway → offline signer, short-lived gateway keys.
- Dependency floor: `cryptography>=49`.

### Compatibility
- Keys, ciphertexts and envelopes created by v0.2 still decapsulate/open. New keys always use the
  standard schemes. Scheme names changed: `X25519+ML-KEM-768` → `X-Wing`, `X25519` → `DHKEM-X25519`,
  hybrid ML-KEM-1024 → `MLKEM1024-P384` (P-384 instead of X25519 as the classical half).
