# pqchannel receipts v1: post-quantum signed receipts

Status: **prototype, not externally reviewed.** Code: `src/pqchannel/receipts.py`,
`src/pqchannel/receipts_cli.py`, gateway hook in `src/pqchannel/ohttp_gateway.py`.
Tests: `tests/test_receipts.py`.

## 1. Purpose

Prove, for decades, *who sent what and when* (meter readings, medical device data, insurance
submissions) without storing the content. The operator keeps an append-only log of signed receipts;
each receipt holds only the SHA-256 of the content. Signatures use `pqchannel.sign` (default hybrid
Ed25519 + ML-DSA-65, or pure ML-DSA in `pq` mode), so they are meant to stay convincing after
large quantum computers exist, as long as SHA-256 and ML-DSA hold.

What is provable, and by whom:

* **A sender holding its full signed receipt** (returned by `issue()`, or the gateway's
  `pq-receipt-record` header) can show any third party, together with the original content and the
  operator's public key, that the operator signed "subject S sent content with this digest, request id
  R, at operator time T, as record `seq` of log L". This holds even if the operator later deletes or
  truncates its log. It does not by itself prove the record is *still* in the log, or that the
  operator did not also sign other, conflicting records.
* **A `seq:hash` pair alone** (the `pq-receipt` header) is *not* signed; it only lets the holder
  check a record the operator produces later. Keep the full record.
* **An auditor holding the log plus an external anchor** (checkpoint or head) can verify that every
  record up to the anchor is intact, in order and signed.

## 2. Format

The log is a UTF-8 (in practice ASCII) JSON Lines file. One record per line, each line is the
**canonical encoding** of the record followed by `\n`.

**Canonical encoding**: `json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
Verifiers parse with duplicate keys rejected and require the line bytes (without the trailing `\n`) to
be **exactly** the canonical encoding of the parsed record, `sig` included; any other spelling of the
same JSON (whitespace, key order, escapes, duplicate keys) is rejected as malformed, so the bytes that
were hashed and signed are the bytes that are read.
All string fields are restricted to printable ASCII (0x20..0x7E) and all numbers are non-negative
integers, so the encoding is easy to reproduce in other languages (keys sorted by byte value, only
`"` and `\` escaped).

### Receipt record

```json
{"v":1,"log":"<log id>","seq":0,"time":1767225600000,"subject":"meter-17","request_id":"a1b2...",
 "digest":"sha256:<hex of sha256(content)>","meta":{"status":"200","path":"/api/readings"},
 "prev":"genesis","sig":"<base64>"}
```

| field | meaning |
|---|---|
| `v` | 1 |
| `log` | log id (random 128-bit hex unless set); identical in every record of a file |
| `seq` | 0, 1, 2, ... with no gaps |
| `time` | issuer clock, unix milliseconds |
| `subject` | client / device id, `-` if unauthenticated (1..256 chars) |
| `request_id` | caller-supplied id (1..256 chars) |
| `digest` | `sha256:` + hex SHA-256 of the content. The content itself is never stored |
| `meta` | at most 16 string->string entries, keys <= 64, values <= 256 chars, <= 2048 bytes encoded |
| `prev` | `genesis` for seq 0, otherwise the hash of the previous record |
| `sig` | base64 of a `pqchannel.sign` signature |

### Checkpoint record

```json
{"v":1,"log":"...","type":"checkpoint","seq":42,"time":...,"head":"sha256:...","count":42,
 "prev":"sha256:...","sig":"..."}
```

`head` = `prev` = hash of the record before it, `count` = `seq` = number of records before it.
A checkpoint is part of the chain like any other record.

### Signature and hash

* **Signed message**: canonical encoding of the record *without* `sig`; signature context
  `b"pqchannel receipt v1"`.
* **Record hash**: `"sha256:" + hex(SHA-256(canonical encoding of the full record, sig included))`.
  This is what the next record's `prev`, the gateway's `pq-receipt` header, `--expect-head` and
  checkpoints refer to.

## 3. API

```python
from pqchannel.receipts import ReceiptLog, verify_log, verify_receipt, request_content
log = ReceiptLog("receipts.jsonl", signer, log_id=None, fsync=True)   # signer: pqchannel.signers.*
r = log.issue(subject, request_id, content_bytes, meta={"kind": "reading"})  # -> Receipt
r.to_json(); r.to_b64url(); r.seq; r.hash; r.header_value()   # "<seq>:sha256:<hex>"
cp = log.checkpoint()                          # appended and returned
res = verify_log(path, signer_pub, since=None, expect_head=None, checkpoint=None, time_tolerance_ms=2000)
res.ok, res.count, res.first_time, res.last_time, res.head, res.errors  # errors: [(line, message)]
verify_receipt(receipt_json, signer_pub, content=None)  # raises InvalidSignatureError / ReceiptError
```

Writer behaviour: a thread lock plus (POSIX) an exclusive `flock` around each append, so several
threads and processes (gateway + `receipts checkpoint`) can share one file. On open, and whenever the
file grew because of another writer, the last line is parsed and its signature verified; if it does
not verify (wrong key, edited, torn write without final newline) **nothing is appended**. With
`fsync=True` (default) each append is fsynced before the receipt is returned.

## 4. Verification procedure

`verify_log` / `pqchannel receipts verify` read the file from the first line and check **every**
record (lines are read with a bounded `readline`; lines over 64 KiB are rejected without being loaded):

1. each line is a well-formed record in exact canonical encoding (no duplicate keys, exact field
   set, types, limits) - else *malformed line*; the next line is reported as unverifiable chain;
2. same `log` id as the first record;
3. `seq` = previous + 1, first = 0 - else *seq gap*, *duplicate seq* or *seq goes backwards*;
4. `prev` = hash of the previous record, first = `genesis` - else *broken chain*;
5. `time` does not go backwards by more than the tolerance (default 2 s);
6. the signature verifies with the **pinned** signer public key - else *bad signature*.
   `--since` only selects which records are counted and reported (count, time range); it never skips
   a check, because `time` is chosen by whoever wrote the record. If no record is at or after
   `--since`, verification fails ("no records at or after --since");
7. `--expect-head H`: a record with hash H must exist in the file; `--checkpoint F`: the checkpoint in
   F must have a valid signature and a record with the same hash must exist in the file.

The reported `head` is the hash of the last record that passed every check. Errors carry the
1-based line number. Example: editing a field gives *bad signature* on that line
and *broken chain* on the next; deleting a line gives *seq gap* + *broken chain* on the line that
followed it; a foreign record gives *bad signature*; a copied line gives *duplicate seq*.

A single receipt (`verify_receipt`, `receipts verify-one`) - canonical JSON (one trailing newline
allowed) or its unpadded base64url form - is checked for canonical encoding, structure and signature,
and optionally that `digest == sha256(content)`.

## 5. What the hash chain does and does not detect

* Detected: modification, insertion, deletion and reordering **anywhere before the last record**.
* **Not detected by the chain alone: truncation of the tail.** Removing the last N lines leaves a
  shorter, perfectly valid chain. To detect it, the head must be anchored *outside* the log host:
  run `pqchannel receipts checkpoint` periodically and store the output somewhere the log operator
  cannot rewrite (WORM bucket, a second organisation, e-mail to an auditor, a timestamping authority),
  then verify with `--checkpoint` / `--expect-head`. Records after the last anchor remain truncatable.
* Full signed receipts handed to senders survive truncation: a sender holding signed record *n* can
  prove the operator issued it, and anyone comparing it with the log sees if record *n* is missing or
  different. A bare `seq:hash` proves nothing to a third party.
* The signer can rewrite the whole log (re-sign everything). Only external anchors and receipts held
  by third parties protect against a dishonest operator holding the key.

## 6. OHTTP gateway hook

`create_ohttp_gateway_app(..., receipts=ReceiptLog(...), receipt_fail_open=False)` (also on
`create_ohttp_router`). With `receipts=None` (default) the gateway behaves exactly as before.

When set, a receipt is issued for every request that passed all gateway checks, was sent upstream
and got a response (any status). Rejected requests and upstream failures (inner 502) get no receipt.

* `subject` = authenticated client id, or `-`;
* `request_id` = the `pq-request-id` of the request;
* `digest` = SHA-256 of `request_content(method, path, body)`:
  `b"pqchannel receipt request v1\x00" || u64be(len(m)) || m || u64be(len(p)) || p || u64be(len(b)) || b`
  where `m` = method, `p` = path (with query) as UTF-8 exactly as in the decrypted Binary HTTP
  request, and `b` = body. **Headers are not covered**;
* `meta` = `{"status": "<upstream status>", "path": "<path, percent-encoded to printable ASCII, max 256>"}`.

The inner (encrypted, authenticated) response gets two headers; any upstream headers with these
names are removed first:

* `pq-receipt: <seq>:sha256:<record hash>` - short reference (unsigned);
* `pq-receipt-record: <unpadded base64url of the canonical signed record bytes>` - the full receipt
  (about 6 KB with the default hybrid signer). Clients should store it: it is the proof.

Because they are inside OHTTP encryption, an intermediary can neither strip nor forge them. To check
a held receipt: save the header value to a file and run
`pqchannel receipts verify-one --receipt r.b64 --pin signer.pub.json --content-file body --http-method POST --http-path /api/...`.

**Receipt failures** (disk full, signer/HSM down, tail does not verify) are logged by exception type
only. Default **fail-closed**: the client gets inner `503` with `pq-error: receipt_unavailable` instead
of the upstream response. Be aware that **the upstream call has already happened** at that point:
fail-closed means "the gateway does not claim success it cannot prove", not "the request was not
executed". The inner response carries `pq-upstream-status` with the upstream's status code, and the Python
client raises `ReceiptUnavailableError` (with `.upstream_status`) instead of returning a plain 503, so
calling code does not mistake it for "not done" and resend it under a new request id. A retry with the
same request id is refused as `duplicate_request` within the replay window.
`receipt_fail_open=True` returns the upstream response without `pq-receipt`; availability is kept but
that request has no proof.

Receipt signing runs in a worker thread; with a hybrid signer and fsync each receipt costs on the
order of a millisecond plus one fsync, and appends are serialised.

## 7. CLI

```
pqchannel receipts verify --log receipts.jsonl --pin signer.pub.json [--since 2026-01-01T00:00:00Z]
                          [--expect-head sha256:...] [--checkpoint cp.json] [--json]   # exit 0 / 1
pqchannel receipts show --log receipts.jsonl --seq 17            # prints the record and its hash (unverified)
pqchannel receipts checkpoint --log receipts.jsonl --signer signer.json --out cp-2026-12-06.json
                          # or --signer-env VAR / --signer-cmd CMD --signer-pub FILE
pqchannel receipts verify-one --receipt r.json|r.b64 --pin signer.pub.json [--content-file F
                          [--http-method POST --http-path /api/x]]
```

## 8. Security notes and limitations

* Prototype, **not externally reviewed**. Format version 1 may change.
* Time comes from the issuer's clock; it is the operator's assertion, not a trusted timestamp. The
  writer never lets it go backwards (`max(now, last time)`), so after a clock step back several
  records may share a timestamp. Use an
  RFC 3161 timestamp or similar on checkpoints if third-party time evidence is needed.
* Tail truncation is only detectable against an external anchor (section 5).
* With a key file (`--signer`, `--signer-env`) the signing key sits on the gateway host next to the
  log, and whoever takes the host can forge receipts; `ohttp-serve` prints a warning in that case.
* A key compromise lets the attacker forge receipts with any time. Keep the signer in an HSM
  (`--signer-cmd`), rotate by starting a new log, and archive the public key with the log. There is
  no in-log key rotation or revocation.
* The digest of low-entropy content (e.g. a small meter reading) can be brute-forced from the receipt.
  If that matters, include a random nonce in the content the sender hashes (the gateway hook hashes
  the full request including path and body, which helps but is not a guarantee).
* One file = one log from genesis; no rotation/segmenting, no Merkle tree inclusion proofs yet
  (verifying a receipt's inclusion means scanning the log).
* Cross-process locking uses POSIX `flock`; on Windows only threads within one process are serialised,
  and network file systems may not honour `flock`.
* After a crash mid-write the log ends without a newline and the writer refuses to append; an
  operator must inspect and repair it (and `verify` will report the torn line).
