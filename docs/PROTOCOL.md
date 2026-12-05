# PQC-1 Protocol Specification (v1, draft)

Status: **draft / POC, v0.2**. Not yet externally reviewed. This document is normative for the
reference implementation in `pqchannel/` and is intended to let other teams build
compatible clients or servers in other languages (Java, .NET, Node.js, Go).

The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Goals and non-goals

**Goals**

* Confidentiality and integrity of application data **end-to-end**, independent of TLS.
  TLS may be terminated, inspected or fully compromised by an attacker without exposing data.
* Post-quantum security: resistance to "harvest now, decrypt later" using NIST-standardised
  ML-KEM (FIPS 203) and ML-DSA (FIPS 204).
* Hybrid construction: the channel stays secure as long as **either** the classical
  (X25519 / Ed25519) **or** the post-quantum (ML-KEM-768 / ML-DSA-65) component is unbroken.
* Server authentication by a pinned long-term identity (not by the Web PKI).
* Forward secrecy (ephemeral key exchange per session).
* Replay and reordering protection.

**Non-goals (v1)**

* Client authentication (any client may open a session; authorise at the application layer).
* Hiding metadata: request sizes, timing, the server's identity public key and the session id
  are visible to a network observer.
* Protection against a compromised endpoint (client host or gateway host).

## 2. Cryptographic building blocks

| Purpose | Algorithm | Parameters / encoding |
|---|---|---|
| Classical key exchange | X25519 (RFC 7748) | 32-byte raw public keys |
| PQ key encapsulation | ML-KEM-768 (FIPS 203) | encapsulation key 1184 B, ciphertext 1088 B, shared secret 32 B |
| Classical signature | Ed25519 (RFC 8032, pure) | public key 32 B, signature 64 B |
| PQ signature | ML-DSA-65 (FIPS 204, pure, empty context) | public key 1952 B, signature 3309 B |
| Hash | SHA-384 (transcript), SHA-256 (fingerprint) | |
| KDF | HKDF-SHA384 (RFC 5869) | |
| AEAD | AES-256-GCM (NIST SP 800-38D) | 12-byte nonce, 16-byte tag |

All binary values are carried as **standard base64 with padding** (RFC 4648 §4) inside JSON.

## 3. Identifiers

```
PROTOCOL_VERSION = "PQC-1"
CIPHER_SUITE     = "X25519MLKEM768_Ed25519MLDSA65_AES256GCM_SHA384"
```

## 4. Server identity and fingerprint

The server holds a long-term **identity key pair** consisting of an Ed25519 key and an
ML-DSA-65 key. Its public form:

```json
{
  "alg": "Ed25519+ML-DSA-65",
  "ed25519": "<b64, 32 bytes>",
  "mldsa65": "<b64, 1952 bytes>",
  "fingerprint": "<hex>"
}
```

```
fingerprint = lowercase_hex( SHA-256( "PQC-1 identity" || 0x00 || ed25519_pk || mldsa65_pk ) )
```

Clients MUST obtain the expected fingerprint **out-of-band** (configuration, deployment
pipeline, signed manifest). The `fingerprint` field in messages is informational only; a client
MUST recompute it from the received public keys. `GET /pqc/v1/identity` exists for diagnostics
and MUST NOT be used as a source for pinning.

A hybrid signature is the concatenation:

```
hybrid_sig = Ed25519.Sign(m) (64 bytes) || ML-DSA-65.Sign(m) (3309 bytes)
```

Verification MUST succeed for **both** parts.

## 5. Transport

PQC-1 runs over HTTP(S) with JSON bodies (`Content-Type: application/json`).
The default path prefix is `/pqc/v1`.

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/pqc/v1/handshake` | ClientHello → ServerHello |
| `POST` | `/pqc/v1/msg` | encrypted request record → encrypted response record |
| `GET`  | `/pqc/v1/identity` | diagnostics only |
| `GET`  | `/healthz` | liveness (gateway only, no crypto) |

## 6. Handshake

### 6.1 ClientHello

The client generates a fresh X25519 key pair and a fresh ML-KEM-768 key pair.

```json
{
  "v": "PQC-1",
  "suite": "X25519MLKEM768_Ed25519MLDSA65_AES256GCM_SHA384",
  "client_random": "<b64, 32 random bytes>",
  "x25519": "<b64, client ephemeral X25519 public key>",
  "mlkem768_ek": "<b64, client ephemeral ML-KEM-768 encapsulation key>"
}
```

### 6.2 Server processing

1. Reject (HTTP 400, `handshake_failed`) if the body exceeds 16 KiB (HTTP 413), is not a JSON object with
   exactly the five ClientHello fields as strings, `v` or `suite` differ, `client_random` is not 32 bytes,
   `client_random` was already seen within the session lifetime (replayed ClientHello), or any key fails to
   decode / validate. Servers SHOULD rate-limit handshakes per client (HTTP 429) and MUST answer HTTP 503
   (`busy`) rather than evict live sessions when their session table is full.
2. Generate a fresh X25519 key pair; `ss_x25519 = X25519(server_eph_priv, client_x25519)`.
3. `(ss_mlkem, mlkem768_ct) = ML-KEM-768.Encaps(client_mlkem768_ek)`.
4. `session_id` = 16 random bytes, lowercase hex (32 chars).
5. Build `ServerHelloCore`:

```json
{
  "v": "PQC-1",
  "suite": "...",
  "server_random": "<b64, 32 random bytes>",
  "session_id": "<32 hex chars>",
  "x25519": "<b64, server ephemeral X25519 public key>",
  "mlkem768_ct": "<b64, 1088 bytes>",
  "identity": { "alg": "...", "ed25519": "...", "mldsa65": "...", "fingerprint": "..." }
}
```

6. Compute the transcript hash (§6.4), sign it (§6.5), add `"signature": "<b64 hybrid_sig>"`
   and return the resulting **ServerHello**.
7. Derive traffic keys (§7) and store the session.

### 6.3 Client processing

1. Check `v` and `suite`.
2. Recompute the fingerprint from `identity.ed25519` and `identity.mldsa65`; compare it
   in constant time with the pinned value. On mismatch: abort (**possible MITM**).
3. Remove `signature` from the ServerHello to obtain `ServerHelloCore`; compute the transcript
   hash; verify the hybrid signature. On failure: abort.
4. `ss_x25519 = X25519(client_eph_priv, server_x25519)`;
   `ss_mlkem = ML-KEM-768.Decaps(client_dk, mlkem768_ct)`.
5. Derive traffic keys (§7).

### 6.4 Transcript hash

```
canon(obj)   = JSON with keys sorted, separators "," and ":", no whitespace, ASCII only
               (Python: json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True))
th = SHA-384( u32be(len(canon(ClientHello)))     || canon(ClientHello)
            || u32be(len(canon(ServerHelloCore))) || canon(ServerHelloCore) )
```

Implementations in other languages MUST reproduce this canonical form byte for byte.
All values are ASCII strings (base64, hex, fixed identifiers) and one nested object, which keeps
canonicalisation simple.

### 6.5 Handshake signature

```
signed_message = "PQC-1 server handshake signature" || 0x00 || th
signature      = hybrid_sig(signed_message)
```

Because `th` covers both ephemeral key shares, the KEM ciphertext, both randoms, the session id
and the identity, any substitution by an attacker invalidates the signature.

## 7. Key schedule

```
IKM  = ss_mlkem (32 B) || ss_x25519 (32 B)
OKM  = HKDF-SHA384(IKM, salt = th, info = "PQC-1 traffic keys v1", L = 64)
k_c2s = OKM[0:32]     # client → server
k_s2c = OKM[32:64]    # server → client
```

## 8. Records

### 8.1 Envelope

```json
{ "session_id": "<32 hex>", "seq": <integer >= 1>, "ct": "<b64 AES-256-GCM ciphertext||tag>" }
```

Servers MUST validate the envelope strictly before any other work: `session_id` matches `^[0-9a-f]{32}$`,
`seq` is a JSON integer (not a string, boolean or float) with `1 <= seq <= 2^63-1`, `ct` is a string,
and the body is within the configured size limit (HTTP 413 otherwise). The session is looked up
**before** `ct` is decoded.

### 8.2 Nonce and associated data

```
nonce(dir, seq) = dir_prefix (4 bytes) || u64be(seq)
                  dir_prefix: c2s = 00 00 00 01, s2c = 00 00 00 02
aad(dir, seq)   = ASCII "PQC-1|" || session_id || "|" || dir || "|" || decimal(seq)
                  dir is the literal string "c2s" or "s2c"
```

### 8.3 Sequencing and replay protection

* The client sends requests with `seq = 1, 2, 3, ...` and MUST NOT reuse a value in a session.
* The server MUST reject a record whose `seq` is not strictly greater than the last
  successfully decrypted `seq` of that session (HTTP 409, `replay_detected`). It updates the
  counter only after successful decryption.
* The server encrypts the response under `k_s2c` with the **same** `seq` as the request.
  The client MUST check that the response envelope carries the same `session_id` and `seq`.

### 8.4 Inner payload

Request (plaintext of a c2s record):

```json
{ "method": "POST", "path": "/api/orders", "headers": [["content-type", "application/json"]],
  "body": "<b64 request body>" }
```

Response (plaintext of an s2c record):

```json
{ "status": 200, "headers": [["content-type", "application/json"], ["set-cookie", "a=1"], ["set-cookie", "b=2"]],
  "body": "<b64 response body>" }
```

`headers` is a list of `[name, value]` pairs so repeated headers (e.g. `Set-Cookie`) survive. Receivers
SHOULD also accept a JSON object (v0.1 format).

**Gateway policy** (reference implementation): `path` must start with a single `/`, must not contain a
scheme, authority, backslash, control characters or a `..` segment (also percent-encoded), and after
normalisation must fall under a configured allowed prefix (else inner `403`); `method` must be in the
allowed set (else inner `405`). The gateway drops client-supplied `Forwarded`, `X-Forwarded-*`,
`X-Real-IP`, sets `X-Forwarded-For` to the outer peer address and adds `X-PQC-Channel: PQC-1`. It never
stores upstream cookies (each client's own `Cookie` header passes through).

The gateway drops hop-by-hop headers (`connection`, `keep-alive`, `te`, `trailers`,
`transfer-encoding`, `upgrade`, `host`, `content-length`, `proxy-*`).

## 9. Errors

| HTTP | `error` | Meaning | Client action |
|---|---|---|---|
| 400 | `handshake_failed` | bad ClientHello | fix client |
| 400 | `bad_envelope` / `bad_payload` | malformed record | fix client |
| 400 | `integrity_failure` | AEAD tag check failed (tampering) | alert; new handshake |
| 401 | `unknown_session` | session unknown or expired | new handshake; re-send **only** safe methods (GET/HEAD/OPTIONS) |
| 409 | `replay_detected` | sequence number reuse | alert |
| 413 | `too_large` | body over the size limit | reduce payload |
| 429 | `rate_limited` | too many handshakes from this client | back off |
| 503 | `busy` | session table full of live sessions | back off and retry |

**Error replies are not authenticated** (they travel outside the AEAD). An attacker who controls the
transport can let a request reach the server and then forge a `401`. Clients therefore MUST NOT
automatically re-send non-idempotent requests after a `401`; the reference SDK raises
`SessionExpiredError` instead. Error messages are generic and MUST NOT disclose internal state.

Error bodies: `{"error": "<code>", "message": "<text>"}`.

## 10. Session lifetime

Reference defaults: idle TTL 900 s, absolute lifetime 8 h, max 100,000 records per session,
max 10,000 sessions per gateway node (new handshakes get 503 when full; live sessions are never evicted),
handshake rate limit 20/s per client IP (burst 40), max message 10 MiB. Sessions live in memory in v1; see `docs/ARCHITECTURE.md` for
the production design (shared store, rekeying, resumption).

## 11. Security considerations

* **Pinning is the root of trust.** Whoever controls fingerprint distribution controls
  authentication. Distribute it through an integrity-protected channel.
* **Concurrency:** strict increasing `seq` means concurrent in-flight requests on one session
  can arrive out of order and be rejected. Clients MUST serialise requests per session (the reference
  SDK does) and use several sessions for parallelism. (A sliding replay window is planned.)
* **Metadata:** sizes and timing leak; pad payloads if this matters.
* **Gateway position:** data is plaintext between the gateway and the upstream service; the
  gateway MUST sit inside the upstream's trust boundary (same host, pod or segment) and MUST only
  forward to its configured upstream.
* **Implementation:** use vetted libraries for ML-KEM/ML-DSA (OpenSSL 3.5+, BoringSSL,
  Bouncy Castle, liboqs; in Python `cryptography>=48`). Do not hand-roll the primitives.

## 12. Test vectors

Because both sides use fresh randomness, interoperability is best tested end-to-end against
the reference gateway:

```bash
pqchannel keygen --out /tmp/id.json
pqchannel serve --identity /tmp/id.json --upstream http://127.0.0.1:8001 --port 9443
# your client: handshake against http://127.0.0.1:9443/pqc/v1/handshake with the printed fingerprint
```

Deterministic vectors (fixed ephemeral seeds) are a planned addition.
