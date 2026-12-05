# pq-secure-channel — independent QA / security review

Reviewer scope: `pqchannel/{crypto,protocol,server,client,keys,cli}.py`, demo, tests, packaging, CI, Docker, docs.
I reviewed a snapshot copied to `/tmp/review-qa` (2026-12-03). I did not modify the original tree. The README.md I checked is the snapshot version. I also grepped the newer `README.en.md` and `docs/PROTOCOL.md` in the live tree, read-only, for the doc findings.
Environment: Python 3.13, cryptography 51.0.0 (OpenSSL 4.0.2), fastapi 0.165, httpx 0.29, uvicorn 0.54.
Repro scripts are in `/home/claude/reviews/qa_scripts/`. Run them from the project root with `PYTHONPATH=<project> NO_PROXY=localhost,127.0.0.1`.

## 0. Baseline results

| Check | Result |
|---|---|
| `pip install -e .[dev]` (fresh venv) | OK. Wheel contains only `pqchannel/*` and `pqchannel` console script works (`keygen`, `fingerprint`, `serve`, `request`). |
| `pytest -q` | **10 passed** (1 Starlette deprecation warning: "Using httpx with starlette.testclient is deprecated; install httpx2"). |
| `python -m demo.run_local` | All 5 scenarios PASS (leak baseline, eavesdrop, replay 409, bit-flip 400, impersonation rejected). |
| `docker compose config -q` | Valid. `docker compose up` **not executed**: no Docker daemon in the review sandbox. |

### What is correct (verified by reading and/or testing)
- Transcript = SHA-384 over length-prefixed canonical JSON of the full ClientHello and the full ServerHello minus signature. Version, suite, both randoms, session_id, both key shares, the KEM ciphertext and the identity keys are all signed. Swapping the key share or ciphertext is rejected (test + manual).
- Signature: the domain-separated context `"PQC-1 server handshake signature\0" || th` is signed by **both** Ed25519 and ML-DSA-65. Both must verify. The fingerprint uses its own context, and the pin is compared with `compare_digest` after recomputing it from the keys; the server-supplied `fingerprint` field is ignored.
- KEM/DH validation: OpenSSL enforces the ML-KEM-768 encapsulation-key modulus check (1184 × `0xff` → 400). An all-zero/low-order X25519 point → 400 ("Error computing shared key"). Wrong lengths → 400.
- Keys and nonces: separate c2s/s2c keys from HKDF-SHA384(salt = th), distinct 4-byte direction prefixes, AAD = version|sid|dir|seq. Server→client nonce reuse is impossible because every request seq is accepted at most once.
- Replay: tag verification happens before `last_recv_seq` advances. Forged/junk records with a valid session_id do not change state (verified: after junk at seq=5, the real seq=1 is still accepted). Reusing a session_id from another client → 400 integrity_failure.
- Gateway does not follow redirects (httpx default). CRLF in path, header value or method is rejected by httpx/h11 (→ 502).

---

## 1. Findings

Legend: **V** = verified by running code, **R** = by code reading, **S** = suspicion / not fully demonstrated.

| # | Sev | Where | Finding | Evidence | Fix |
|---|---|---|---|---|---|
| H1 | **High** | `server.py:146-148` | **Gateway shares one httpx cookie jar across all clients/sessions.** An upstream `Set-Cookie` sent to client A is stored in the gateway's `AsyncClient` and **replayed on every later request from any other client**. The result is cross-user session confusion or hijack on any cookie-authenticated upstream. | **V** `attack2.py` (real uvicorn): victim `GET /login` → upstream sets `SESSIONID`. A *different* `PQClient` (new handshake) then does `GET /whoami`, and the upstream receives `Cookie: SESSIONID=victim-secret-cookie; second=2`. | Disable the jar (fix verified in `fixcheck.py`): see snippet F-H1. Add a regression test with two clients. |
| H2 | **High** | `client.py:99-108`; `docs/PROTOCOL.md:229` ("new handshake, retry once"); ARCH §11.1 | **An unauthenticated HTTP 401 makes the SDK silently re-send the request in a new session, so the replay protection can be bypassed and requests execute twice.** Error responses are not authenticated. An attacker who breaks TLS (the stated threat model) forwards the encrypted POST to the gateway, where it executes, and then returns `401` to the client. The client re-handshakes and sends the same request again. | **V** `attack4.py`: one `c.post("/api/orders", …)` returns 200 to the caller, and the backend now holds **2 claims** (`ORD-00001`, `ORD-00002`). | Never auto-retry after an unauthenticated signal for non-safe methods. See F-H2. Long-term: put a client `request_id` inside the encrypted payload and keep a server-side idempotency cache, or have the client re-handshake *proactively* before the TTL. Update PROTOCOL.md §9 and ARCH §11.1. |
| M1 | Medium | `server.py:98-99, 110-116` | **No request-size limits. The `/msg` envelope is fully read, JSON-parsed and base64-decoded *before* the session lookup**, so the work is done for unauthenticated callers. `/handshake` also accepts arbitrary extra fields, which are then hashed. Upstream responses are buffered whole and grow about 1.33× from base64, then are copied again into JSON. | **V** `attack5.py`: a 200 MB envelope with `session_id:"nope"` gets 401 after 6.6 s, and process peak RSS grows by about 1.16 GB. **V** `attack3.py`: a ClientHello with a 5 MB junk field → 200. | Cap the body before parsing, validate field types and lengths, and look up the session before decoding `ct`. See F-M1. Also cap the upstream response size (`client.stream(...)` with a limit) and set the limit at the LB. |
| M2 | Medium | `server.py:49-55, 96-106` | **Handshake flood / session-table eviction.** A ClientHello can be **replayed verbatim** at zero client cost, and each replay costs the server ML-KEM encaps + X25519 + Ed25519 + ML-DSA sign and creates a session. When the table is full, the *least recently used* (i.e. idle legitimate) session is evicted. `put()` does an O(n) purge plus an O(n) `min()` under a global lock. There is no rate limit (documented gap G13, but this low-cost replay variant is not noted). | **V** `attack3.py`: 300 handshakes from **one** replayed hello were all accepted (301 sessions). **V** `attack4.py`: with `max_sessions=50`, 50 replayed hellos evict the victim's session. `server_respond` ≈ 0.37 ms; `put()` at 10k sessions ≈ 0.57 ms with the lock held. | Per-IP rate limit and per-IP session cap. Keep "half-open" sessions (no authenticated record yet) in a small separate pool with a short TTL (e.g. 30 s) and promote them on the first valid record, so floods evict only half-open sessions. Use `OrderedDict` with `move_to_end` for O(1) LRU. Optionally run `server_respond` in a threadpool. |
| M3 | Medium | `server.py:153-159` | **Gateway forwards any path, method and header from any anonymous client.** (a) Dot-segments escape the configured upstream base path. (b) Client-controlled `X-Forwarded-For`, `X-Real-IP`, `Forwarded` and `Authorization` pass through unchanged, and the gateway adds no XFF of its own. Upstreams that trust the gateway's source IP or XFF are bypassed. The gateway is also a WAF bypass (ARCH G14). Host-level SSRF was **not** reproducible: httpx drops the authority of `//evil.com/x` (→ upstream `/x`), and `http://evil/x` becomes `/http://evil/x`. That safety comes from httpx's URL-merge behaviour, not from the code. | **V** `attack1.py` with `--upstream http://127.0.0.1:8011/api`: `/../admin` → upstream `/admin`; `/a/../../etc` → `/etc`; `/%2e%2e/admin` → upstream decodes to `/api/../admin`. Headers seen upstream: `x-forwarded-for: 10.0.0.1`, `x-real-ip: 127.0.0.1`, `authorization: Bearer x`. | Validate and normalise the path explicitly. Add a path-prefix allowlist, a method allowlist and a header allowlist. Strip `forwarded`/`x-forwarded-*`/`x-real-ip`, then set the gateway's own values (the handler needs the outer `Request`). See F-M3. |
| M4 | Medium | `client.py:99-105`; `protocol.py:330-338` | **`PQClient` is not safe for concurrent use but looks like it is** (it has a `_lock`). The seq is allocated under the lock, but the POST goes out after the lock is released, so parallel requests arrive out of order and are rejected with 409. Documented in ARCH §6.4, PROTOCOL §11 and README.en ("should be serialised"), but the SDK does not enforce it. | **V** `attack3.py`: 32 GETs from 8 threads on one client: **13/32 failed** with `409 replay_detected`. | Short term: in the SDK, hold a per-session send lock across `seal_next` + POST, or keep a session pool. Server: add an IPsec/DTLS-style sliding window (bitmap of the last 64–1024 seqs). |
| M5 | Medium | `pyproject.toml` (`cryptography>=46`); README.md:42/44; README.en.md:52; architecture.html:277 | **The minimum dependency is wrong.** cryptography 46 has no `mlkem`/`mldsa` modules. 47 imports them, but the PyPI wheel raises `UnsupportedAlgorithm` for both ML-KEM-768 and ML-DSA-65. **48** works. A constrained resolver (e.g. a corporate mirror pinned to 46/47) installs successfully and then fails at runtime. | **V** fresh venvs: 46.0.0 → `ImportError: cannot import name 'mlkem'`; 47.0.0 → `ML-KEM-768 is not supported by this backend` / `ML-DSA-65 is not supported…`; 48.0.0 → OK. | `"cryptography>=48"` and update the three docs. Optionally add a CI job that runs against the minimum versions. |
| L1 | Low | `server.py:112`, `crypto.py:234` | `seq ≥ 2**64` with a valid session_id → **HTTP 500**: `OverflowError` from `to_bytes(8)` is not a `ValueError`, so it isn't caught. PROTOCOL.md §8 says "integer ≥ 1" but gives no upper bound. | **V** `attack3.py`: `seq=2**64` and `2**70` → 500. | Strict envelope validation (F-M1 snippet): `type(seq) is int and 0 < seq < 2**64`. |
| L2 | Low | `server.py:112` | Envelope fields are coerced rather than validated. `int()` accepts `"5"`, `True` and `1.9` (truncated to 1), and `str()` accepts lists as `session_id`. A legitimate record sent with `seq: 1.9` is accepted as seq 1. There is no cryptographic impact because the AAD binds the int, but the wire format becomes malleable and differs from the spec. | **V** `attack3.py`. | Same as L1: check `isinstance(env, dict)`, `sid` matches `^[0-9a-f]{32}$`, `ct` is `str`. |
| L3 | Low | `server.py:160`; `client.py:117` | Repeated response headers are merged: `r.headers.items()` joins duplicates with `", "`, so multiple `Set-Cookie` headers become one broken header (cookie `Expires=` values contain commas). | **V** `attack1/2.py`: client sees `'SESSIONID=…; SameSite=lax, second=2'`. | Send `[[k, v] for k, v in r.headers.multi_items() if …]` and rebuild with `httpx.Headers(list)` in the client. The same applies to request headers if multi-value support is needed. |
| L4 | Low | `keys.py:15`; `cli.py:16` | (a) `os.open(..., 0o600)` sets the mode only on *creation*. If the file already exists (e.g. 0644), the private key is written world-readable while the CLI prints "mode 0600". (b) `keygen` silently overwrites an existing identity, which breaks every pinned client. | **V** `touch id.json; chmod 644; pqchannel keygen --out id.json` → `644 id.json`. A second `keygen` overwrites without a prompt. | `fd = os.open(path, os.O_WRONLY \| os.O_CREAT \| os.O_EXCL, 0o600)` plus a `--force` flag that unlinks first, or call `os.fchmod(fd, 0o600)` after opening. |
| L5 | Low | `client.py:69, 113`; `protocol.py:366-394` | Malformed server responses raise non-`PQCError` exceptions (`JSONDecodeError`, `AttributeError`), so callers that catch `PQCError` miss them. | **V** MockTransport: handshake 200 `<html>` → `JSONDecodeError`; 200 `[1]` → `AttributeError`. | Wrap `r.json()` in `try/except ValueError → HandshakeError/PQCError`, check `isinstance(sh, dict)`, and add `AttributeError` to the `except` at `protocol.py:393`. |
| L6 | Low | `server.py:62`; `protocol.py:312` | No absolute session lifetime: `created_at` is never used, so a session that keeps sending lives forever (bounded only by `max_records`, and the client controls seq jumps). | **R** | `if now - s.created_at > self.max_lifetime: evict`. ARCH §6.5 already recommends 1–8 h. |
| L7 | Low | `client.py:107` | `self._session = None` is written outside `self._lock`, so it races with other threads (made worse by M4). | **R** | Clear the session under the lock and only if `self._session is session`. |
| L8 | Low | `keys.py:27-29` | `pqchannel fingerprint <private file>` prints the fingerprint of the stored `"public"` block, not of the keys derived from the seeds. A corrupted or edited file prints a fingerprint that doesn't match what `serve` uses. | **V** after editing `"public"`: `load_identity` fp `9f9b…` vs `fingerprint` cmd `ebc8…`. | If `ed25519_seed` is present, derive from `IdentityKey.from_dict(d).public()`. In `load_identity`, check that the stored public block matches the derived one. |
| I1 | Info | `server.py:103,114,123,128` | Error bodies echo internal exception text (library messages, the `int()` digit-limit message, JSON decoder positions). An unauthenticated 409 also discloses `last_recv_seq` (request count) to anyone holding a session_id. No AEAD oracle exists. | **V** `attack3.py` output. | Return fixed messages and log the details server-side (ARCH §11.3 item 3 already lists this). |
| I2 | Info | `server.py:177-179` | `/healthz` is unauthenticated and exposes the live session count (a traffic-volume signal). | **R** | Expose counts only on an internal metrics port. |
| I3 | Info | `server.py:143-148` | The forwarding `AsyncClient` is created at app construction and never closed (no lifespan hook). It is bound to the first event loop: under a non-context-managed `TestClient` every other request failed with `RuntimeError: Event loop is closed` → 502. Fine under a single uvicorn loop. | **V** (first run of `attack1.py`). | Create and close the client in a FastAPI `lifespan`. |
| I4 | Info | protocol | Record sizes and timing leak (no padding). Requests can be delayed and delivered later within the TTL, since there is no timestamp. | **R** (already noted in PROTOCOL §11 "Metadata") | Optional padding buckets; optional timestamp in the inner payload. |
| I5 | Info | `docker-compose.yml` | (a) The `mitm` container mounts the same `/pki` volume that holds `server_identity.json` (the real server private key). The demo stays honest because the proxy only uses `attacker_identity.json`, but a reviewer could object that the "attacker" holds the server key. (b) `client` relies on `sleep 4` with `service_started` and has no healthchecks, which may be flaky on slow CI. (c) Containers run as root. | **R** (daemon not available to run it) | Split volumes (server key only to `pq-gateway`; fingerprint/CA files to client and mitm). Add `healthcheck` on `/healthz` and `condition: service_healthy`. Add `USER app`. |
| I6 | Info | `.github/workflows/ci.yml` | No `permissions:` block (default token scope), actions referenced by tag instead of SHA, and only Python 3.12 tested while `requires-python>=3.10`. Python 3.10 compatibility not verified here. | **R** | `permissions: contents: read`, a matrix of 3.10–3.13, and pinned action SHAs. |

### Suspicions / not demonstrated
- **S1**: `canonical_json` re-serialises the *parsed* ClientHello on the server, while the client hashes its own dict. This works for the current string-only fields. A future numeric or float field, or a non-Python client with a different JSON number encoding, could cause spurious signature failures. Consider hashing the raw received bytes, or restrict hello fields to strings (already effectively the case).
- **S2**: Ephemeral secrets and traffic keys can't be zeroised in Python (ARCH §11.3 item 4). The FS claim holds in the cryptographic sense, but there is no memory hygiene.

---

## 2. Docs vs code

| Doc | Statement | Reality |
|---|---|---|
| README.md:42/44, README.en.md:52, architecture.html:277 | `cryptography ≥ 46` | Needs **≥ 48** (M5). |
| PROTOCOL.md:229, ARCH §11.1 | 401 → "new handshake, retry once" | That behaviour is H2. Restrict it to safe methods and document the caveat. |
| ARCH §9.1 G8 / architecture.html:549,568 | "No upstream allowlist (SSRF risk) — Critical" | Host-level SSRF via the inner path is not reproducible (httpx strips the authority). The real, verified issues are base-path escape, open path/method/header passthrough (M3) and the shared cookie jar (H1). Reword G8 and add H1, H2 and M1 to the gap table. |
| ARCH §11.3 "Anti-replay: strictly increasing seq **per direction** + TTL" | | Only c2s is monotonic. s2c is protected by an exact-match on the request seq (`open_exact`) plus the AAD. The property holds, but the wording is wrong. |
| ARCH §11.3 "downgrade: version (and **in production also suite**) in the signed transcript" | | `suite` is already in both hellos and therefore already signed in the POC. |
| ARCH §11.1 "session_id (16B hex)" | | 16 random bytes = 32 hex chars (PROTOCOL.md §5 already says this correctly). |
| ARCH §6.1 sizes | ServerHello ≈ 8.7 KB JSON | Measured 9,037 B JSON; ClientHello 1,795 B; signature 3,373 B = 64 + 3,309. Close enough, update if precision matters. |
| PROTOCOL.md §8 hop-by-hop list | `proxy-*` | Code strips only `proxy-authenticate` and `proxy-authorization`, and additionally strips `content-encoding` on responses (undocumented). |
| README "Forward secrecy" / ARCH §6.2 timing (<1–2 ms) | | Consistent: measured `server_respond` ≈ 0.37 ms. |

---

## 3. Suggested fixes (snippets)

**F-H1, cookie isolation** (verified to work with httpx 0.29):
```python
import http.cookiejar
def _no_cookies():
    return http.cookiejar.CookieJar(policy=http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))

client = httpx.AsyncClient(base_url=upstream_url.rstrip("/"), timeout=timeout,
                           cookies=_no_cookies(), follow_redirects=False)
```

**F-H2, no blind resend:**
```python
SAFE = {"GET", "HEAD", "OPTIONS"}
...
if r.status_code == 401 and attempt == 1:
    with self._lock:
        if self._session is session:
            self._session = None
    if method.upper() in SAFE:
        continue
    raise SessionExpiredError("session expired; request NOT retried (may or may not have executed)")
```

**F-M1, bounded, validated envelope:**
```python
MAX_ENVELOPE = 1 << 20
SID_RE = re.compile(r"^[0-9a-f]{32}$")

async def _read_json(request, limit):
    if int(request.headers.get("content-length") or 0) > limit:
        raise ValueError("too large")
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > limit:
            raise ValueError("too large")
    return json.loads(buf)

env = await _read_json(request, MAX_ENVELOPE)
if not isinstance(env, dict): ...
sid, seq, ct_b64 = env.get("session_id"), env.get("seq"), env.get("ct")
if not (isinstance(sid, str) and SID_RE.match(sid) and type(seq) is int
        and 0 < seq < 2**64 and isinstance(ct_b64, str)):
    return _error(400, "bad_envelope", "malformed envelope")
session = store.get(sid)          # look up BEFORE decoding ct
if session is None: return _error(401, ...)
ct = b64d(ct_b64)
```
(Use the same reader with a ~8 KB limit for `/handshake`, and reject unknown ClientHello keys.)

**F-M3, path, method and header policy:**
```python
from urllib.parse import urlsplit, unquote
import posixpath
ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
STRIP = HOP_BY_HOP | {"forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip"}

parts = urlsplit(path)
raw = parts.path
if parts.scheme or parts.netloc or "\\" in raw or ".." in unquote(raw).split("/"):
    return {"status": 400, "headers": {}, "body": ""}
norm = posixpath.normpath("/" + raw.lstrip("/"))
if not any(norm == p or norm.startswith(p.rstrip("/") + "/") for p in allowed_prefixes):
    return {"status": 403, "headers": {}, "body": ""}
target = norm + (("?" + parts.query) if parts.query else "")
```
(Client-sent `Cookie` is the client's own and can normally pass through; the cross-client problem is the gateway's jar, fixed by F-H1. Then set `X-Forwarded-For` from the outer `request.client.host`, which means passing the outer Request into the handler.)

**Server sliding window (M4, production):**
```python
W = 1024
def accept(self, seq):            # call after successful AEAD open, under lock
    if seq > self.hi:
        shift = seq - self.hi
        self.bitmap = ((self.bitmap << shift) | 1) & ((1 << W) - 1) if shift < W else 1
        self.hi = seq
        return True
    off = self.hi - seq
    if off >= W or (self.bitmap >> off) & 1:
        return False
    self.bitmap |= 1 << off
    return True
```
(Check the window before decrypting to avoid wasted work, and mark the seq only after the tag verifies.)

---

## 4. Priority
1. H1 and H2 before any pilot that involves real upstreams. Both are small code changes with tests.
2. M1, M5 and the M3 path/header policy (these also close most of ARCH G8 and G13 for the POC).
3. M2 and M4 (rate limit and half-open pool; SDK serialisation).
4. Lows and doc corrections.
