# External cryptographic review: scope and request for proposal (v0.3)

This document is the package to send to an external reviewer (a cryptography consultancy or an
academic group with HPKE/KEM experience). It says what to review, what is already standard, and the
questions we want answered. **No external review has been done yet.**

## 1. What changed since v0.2, and why the scope is smaller

The internal reviews ([fit_review.md](fit_review.md), [prior_art.md](prior_art.md),
[qa_review.md](qa_review.md)) recommended replacing self-designed cryptography with standards. In
v0.3:

| v0.2 (self-designed) | v0.3 | Review need |
|---|---|---|
| Hybrid KEM combiner `SHA3(label‖ss_M‖ss_X‖ct_X‖pk_X)` | **X-Wing** / MLKEM1024-P384 (HPKE KEMs, published combiners) | conformance only |
| Envelope: custom HKDF-SHA384 + AES-GCM layout | **HPKE** RFC 9180 single-shot | conformance only |
| PQC-1 JSON handshake, custom key schedule, record layer | **OHTTP** RFC 9458 + BHTTP RFC 9292 (PQC-1 kept as legacy) | conformance only |
| Pinned identity in handshake | **Signed key bundle** (pqchannel profile) | **design review** |
| (none) | Freshness, request-id dedupe, client auth (pqchannel profile) | **design review** |

## 2. In scope

**A. Design review of the pqchannel profile** ([PROTOCOL_PQC2.md](../PROTOCOL_PQC2.md) §3–§6):
1. Signed key bundle: format, pinning, validity window, downgrade (can an attacker make a client use a
   weaker config listed in a valid bundle?), rollback to an older valid bundle.
2. Client authentication: signature over `enc ‖ SHA-256(BHTTP without signature)`; canonical
   re-encoding on the gateway; binding to `enc`; requirement that the signature field is last.
3. Freshness and idempotency: timestamp window, `SHA-256(enc)` replay cache, request-id dedupe and the
   retry rule (only `422` triggers a retry, same request id). Multi-node behaviour.
4. Error handling: which errors are unauthenticated (pre-decryption) and whether any of them can be
   abused.
5. Hybrid signature construction (Ed25519 + ML-DSA-65 over the same domain-separated message;
   non-separability / stripping).
6. Compact IoT sessions ([PROTOCOL_SESSION.md](../PROTOCOL_SESSION.md), `session.py`, added in 0.4):
   one HPKE setup per session with keys from `Export()`, explicit 64-bit counters as AES-GCM nonces,
   key confirmation in the hello, device authentication by HPKE `mode_psk` or by signature,
   64-message replay window, hello freshness, derived session ids, per-device session quotas,
   uniform hello errors (fixes for findings of an internal review, Dec 2026). Session KATs: `tests/kat/pqchannel_session_v1.json`. Is it sound for lossy, reordering transports (MQTT QoS 0/1, LoRaWAN, UDP)?

**B. Implementation review** (Python `src/pqchannel/`, Java `clients/java/`):
1. `hpke.py` / `Hpke.java`: RFC 9180 key schedule and X-Wing combiner glue on top of pyca/JDK
   primitives (≈ 450 lines Python, ≈ 250 lines Java). pyca 49/50 has no HPKE context/export API,
   which is why this glue exists.
2. `ohttp.py`, `ohttp_gateway.py`, `ohttp_client.py`, `bhttp.py` and Java counterparts: parsing
   robustness (length fields, truncation), constant-time concerns, error paths.
3. `signers.py`: external-signer verification, key file handling.
4. Key rotation and reload in `GatewayKeys` (race conditions, partial writes).

## 3. Out of scope

* The algorithms themselves (ML-KEM, ML-DSA, X25519, Ed25519, AES-GCM, ChaCha20-Poly1305, SHA-2/3)
  and their implementations in OpenSSL (via pyca) and the JDK.
* RFC 9180 / 9458 / 9292 and X-Wing as specifications.
* PQC-1 (legacy, to be retired or reviewed separately if kept for per-session forward secrecy).
* Demo code (`demo/`), benchmarks.

## 4. Evidence already available

* RFC 9180 official vectors, X-Wing vectors, NIST ACVP ML-KEM/ML-DSA KATs in CI.
* Byte-for-byte cross-checks with pyca's own HPKE (all KEMs, AEADs, two KDFs).
* Interop with the reference Rust `ohttp` crate (independent HPKE, no OpenSSL) in both directions,
  and with the Java client on JDK 25.
* Attack demo against a TLS-terminating MITM: eavesdropping, replay, tampering, key substitution.
* RFC 9180 `mode_psk` vectors; session KATs re-derived from the spec text alone.
* Property-based fuzzing (Hypothesis) of every parser: session hello/messages, OHTTP request,
  response and key config, BHTTP, keys, envelopes, signatures; 5,000 inputs per target nightly.

## 5. Questions we want answered

1. Is there any way for an on-path attacker who fully controls TLS to read, modify, replay (with
   effect) or forge a PQC-2 request or response?
2. Is the bundle signature/pinning design sound, including rollback and downgrade?
3. Is client authentication sound against cut-and-paste, reflection and replay?
4. Are the forward-secrecy limits (request side bounded by HPKE key lifetime) acceptable for the
   stated use, and what key lifetime do you recommend?
5. Any interoperability deviations from RFC 9180 / 9458 / 9292 / X-Wing?
6. Implementation defects in parsing, error handling, key handling.
7. Session mode: any key/nonce reuse, cross-session or cross-direction confusion, or replay with
   effect, including after a server restart and in the no-timestamp configuration?

## 6. Practicalities

* Code: tag `v0.3.0` of this repository (≈ 1,500 lines in scope).
* Suggested effort: 5–10 consultant days (design 2–3, implementation 3–7).
* Deliverable: written report with severity ratings; one fix-verification round.
* Contacts and access: to be filled in by the project owner.
