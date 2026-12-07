# PQC-2: Oblivious HTTP with post-quantum HPKE (profile, v1)

PQC-2 replaces the self-designed PQC-1 handshake and record layer with published standards. pqchannel
adds only a thin, explicitly listed profile on top. Status: **draft profile, not externally reviewed**
(see [reviews/EXTERNAL_REVIEW_SCOPE.md](reviews/EXTERNAL_REVIEW_SCOPE.md)).

| Layer | Standard | pqchannel's own part |
|---|---|---|
| Message encryption | **HPKE** RFC 9180, base mode | none |
| Post-quantum KEM | **X-Wing** = HPKE `MLKEM768-X25519` (0x647A), draft-connolly-cfrg-xwing-kem / draft-ietf-hpke-pq | none |
| Request/response encapsulation | **Oblivious HTTP** RFC 9458 §4 | none |
| Plaintext HTTP message | **Binary HTTP** RFC 9292 (known-length) | none |
| Gateway key distribution | RFC 9458 §3 key configs | **signed key bundle** (§3) |
| Freshness, idempotency, client auth | — | **inner header fields** (§4, §5) |

## 1. Goals

Same as PQC-1: an HTTP client and a PQ gateway exchange requests that stay confidential and
authentic even when every TLS hop between them is terminated or broken by an adversary (TLS
inspection, compromised CA, CDN), and that resist harvest-now-decrypt-later. The gateway forwards to
an unchanged backend inside its trust boundary.

Differences from PQC-1:
* **Stateless.** No handshake, no session table. Every request is independent (one HPKE
  encapsulation), so clients are thread-safe and gateways scale horizontally.
* **Interoperable.** Any HPKE + OHTTP implementation with X-Wing can talk to the gateway. CI checks
  this against the reference Rust `ohttp` crate (independent HPKE code, no OpenSSL) and the pqchannel
  Java client (JDK 25 crypto).
* **Forward secrecy trade-off.** OHTTP gives forward secrecy for the *response* only (fresh
  per-response key from the HPKE exporter plus a random nonce). A request is exposed if the gateway's
  HPKE private key leaks *while that key is still kept*. PQC-2 bounds this with short-lived keys
  (`ohttp-rotate --lifetime`, default 7 days; production guidance: 1 day or less) and destroys
  expired keys after a grace period. PQC-1 is kept for flows that need per-session forward secrecy.

## 2. Algorithms

* KEM: `MLKEM768-X25519` (X-Wing, 0x647A) by default. Also accepted: ML-KEM-768 (0x0041),
  ML-KEM-1024 (0x0042), MLKEM1024-P384 (0x0051), DHKEM(X25519) (0x0020, classical, for testing).
* KDF: HKDF-SHA256 (0x0001).
* AEAD: AES-256-GCM (0x0002) preferred, ChaCha20-Poly1305 (0x0003) also offered (the Rust reference
  backend supports only AES-128-GCM / ChaCha20 with X-Wing).
* Signatures (key bundle, client auth): pqchannel hybrid **Ed25519 + ML-DSA-65**. Both signatures are
  over `"pqchannel composite signature v1\0" || scheme_id || len(ctx) || ctx || message`; both must
  verify, so neither half can be stripped.

## 3. Signed key bundle (`GET /pqc/v2/keys`, `application/pqchannel-ohttp-keys`)

OHTTP authenticates the gateway implicitly (only the key holder can decrypt) but says nothing about
how the client gets the right key. PQC-2 signs the standard key list with a long-term hybrid signer
whose fingerprint the client pins:

```
bundle  = signed_part || sig_len(2) || signature
signed_part = "PQKB" || 0x01 || issued_at(8) || expires_at(8) || keys_len(4) || keys
              || signer_pk_len(2) || signer_pk
keys        = application/ohttp-keys (RFC 9458 §3.2)
signature   = pqchannel.sign(signer_sk, signed_part, context = "pqchannel ohttp keys v1")
fingerprint = hex(SHA-256("pqchannel signer v1\0" || signer_pk))
```

Integers are big-endian unsigned; times are Unix seconds. Client rules: fingerprint must equal the
pin, signature must verify, `issued_at - 300 <= now <= expires_at`, then use the first config with a
supported KEM and suite. Configs with unknown algorithms are skipped (RFC 9458 §3.2) but stay covered
by the signature.

The signer private key is used **only** when rotating keys, so it can live offline, in an HSM or in a
KMS ([KEY_MANAGEMENT.md](KEY_MANAGEMENT.md)). The gateway holds only the short-lived HPKE keys.
`GET /.well-known/ohttp-keys` also serves the plain, unsigned list for generic OHTTP clients; such
clients must authenticate it another way.

## 4. Requests (`POST /pqc/v2/ohttp`, `message/ohttp-req` → `message/ohttp-res`)

Exactly RFC 9458 §4.3/§4.4. The plaintext is a known-length BHTTP request. pqchannel clients add these
inner header fields (the gateway strips every `pq-*` field before forwarding):

| Field | Rule |
|---|---|
| `pq-timestamp` | Unix seconds. Required. Rejected if `|now - ts| > window` (default 60 s). |
| `pq-request-id` | 32 lowercase hex chars, random per logical request, **reused on retry**. Required. The gateway executes each id at most once per window. |
| `pq-client-id` | Client identity name (client authentication only). |
| `pq-client-sig` | Client signature, **must be the last header field** (§5). |

Gateway processing order: decapsulate (failures before decryption → plain `400`, or `422` with
problem type `ohttp-key` for an unknown/expired key id) → replay check on `SHA-256(enc)` → BHTTP
decode → timestamp → client authentication → request-id dedupe → per-client path authorization →
forward. Every rejection **after** successful decapsulation is returned *inside* the encrypted
response with a `pq-error` field (`replay_detected`, `stale_request`, `missing_request_id`,
`client_auth_failed`, `client_auth_required`, `duplicate_request`, `client_not_authorized_for_path`,
`upstream_error`), so an on-path attacker can neither read nor forge it.

### Retry semantics

The only unauthenticated reply a client acts on is `422` (key rotated). The client refetches the
signed bundle and resends once **with the same `pq-request-id`**. If the 422 was forged after the
gateway had already executed the request, the gateway answers the retry with an authenticated
`duplicate_request` and does not execute it again. This fixes the PQC-1 issue where a forged
"session expired" could make a POST run twice.

## 5. Client authentication (optional or required per gateway)

```
message   = enc || SHA-256(BHTTP_known_length(request without the pq-client-sig field))
signature = pqchannel.sign(client_sk, message, context = "pqchannel ohttp client auth v1")
pq-client-sig = base64(signature)      (last header field)
```

The gateway removes the last field, re-encodes the request in known-length form, and verifies against
the public key registered for `pq-client-id` (`pqchannel clients-add`). Binding `enc` ties the
signature to this one HPKE encapsulation: a captured signed plaintext cannot be re-sealed under a new
encapsulation. On success the upstream receives `x-pqc-client-id` (client-supplied copies of
`x-pqc-*` and `x-forwarded-*` are always dropped). Each client can be limited to path prefixes.
When a client registry is configured, unsigned requests are refused by default (`401
client_auth_required`), so they cannot bypass the per-client limits; `require_client_auth=False`
(`--allow-unsigned`) accepts them with the gateway-wide limits only.

Replay state (the request's `enc` and `pq-request-id`) is recorded only after the timestamp, the
request id and the client signature have been checked, and anonymous requests use a separate cache.
Both caches fail closed when full (`503 busy`), so anonymous traffic can at worst block other
anonymous traffic, never authenticated clients. The client address used for rate limiting is the
direct peer; `X-Forwarded-For` is believed only from configured `trusted_proxies`, and then only its
right-most hop that is not itself a trusted proxy.

## 6. Key rotation

`pqchannel ohttp-rotate` adds a key with a fresh key id (newest first), drops keys whose expiry is
more than `--grace` in the past, and writes a new signed bundle. The gateway re-reads the key ring
and bundle when their modification time changes, so rotation needs no restart. Clients cache the
bundle until `expires_at` and refetch on `422`.

## 7. Security considerations

* Replay cache and request-id cache are in-memory per node. For several gateway nodes behind a load
  balancer, share them (e.g. Redis) or use sticky routing; otherwise a replay sent to another node
  inside the window is executed.
* Request-side forward secrecy depends on key lifetime (§1).
* Clock skew larger than the window breaks requests; keep NTP.
* The signer is the root of trust. Protect it like a CA key; publish its fingerprint through the
  deployment pipeline, not over the network being protected.
* Traffic analysis: sizes and timing are visible. BHTTP padding is accepted but not generated.

## 8. Test vectors and interop

* HPKE: RFC 9180 official vectors (`tests/kat/hpke_rfc9180_x25519.json`), X-Wing vectors
  (`tests/kat/xwing.json`), byte-for-byte cross-checks with pyca's `hpke.Suite` for every KEM.
* BHTTP: the RFC 9292 example request.
* OHTTP: round trips with the reference Rust `ohttp` crate in both directions (`tests/test_interop_rust.py`)
  and with the Java client (`scripts/interop_java.sh`).
