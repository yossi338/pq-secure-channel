"""
Signed receipts: a post-quantum signed, hash-chained, append-only log of "who sent what and when".

    from pqchannel.receipts import ReceiptLog, verify_log, verify_receipt
    from pqchannel.signers import LocalSigner

    log = ReceiptLog("receipts.jsonl", LocalSigner.load("signer.json"))
    r = log.issue("meter-17", "a1b2...", reading_bytes, meta={"kind": "reading"})
    r.to_json()          # hand this back to the device; it is independently verifiable
    log.checkpoint()     # signed head; anchor it outside the log host (e-mail, WORM bucket, notary)

    res = verify_log("receipts.jsonl", signer_public_key, expect_head="sha256:...")
    res.ok, res.errors   # [(line_number, message), ...]

Content is never stored: a receipt holds only ``sha256(content)``. Format, verification procedure
and limitations: docs/RECEIPTS.md. Prototype, not externally reviewed.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from . import sign
from .errors import InvalidKeyError, InvalidSignatureError, PQCError

try:  # POSIX advisory lock so two processes (gateway + CLI checkpoint) can share one log
    import fcntl
except ImportError:  # pragma: no cover - Windows: in-process lock only
    fcntl = None

RECEIPT_CONTEXT = b"pqchannel receipt v1"
REQUEST_LABEL = b"pqchannel receipt request v1\x00"
GENESIS = "genesis"
VERSION = 1
MAX_STR = 256          # subject, request_id, meta keys/values
MAX_META_KEYS = 16
MAX_META_BYTES = 2048
MAX_LINE_BYTES = 64 * 1024
_RECEIPT_FIELDS = {"v", "log", "seq", "time", "subject", "request_id", "digest", "meta", "prev", "sig"}
_CHECKPOINT_FIELDS = {"v", "log", "type", "seq", "time", "head", "count", "prev", "sig"}


class ReceiptError(PQCError):
    """Malformed receipt, invalid log state, or a receipt that could not be issued."""


# --------------------------------------------------------------------------- #
# Encoding
# --------------------------------------------------------------------------- #
def canonical(record: dict, *, with_sig: bool = True) -> bytes:
    """Sorted-keys, compact, ASCII-only JSON. Without "sig" it is the signed message; with it, the hashed one."""
    d = record if with_sig else {k: v for k, v in record.items() if k != "sig"}
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def record_hash(record: dict) -> str:
    """Hash of a whole record (signature included). This is what the next record's ``prev`` points to."""
    return "sha256:" + hashlib.sha256(canonical(record)).hexdigest()


def content_digest(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(bytes(content)).hexdigest()


def request_content(method: str, path: str, body: bytes) -> bytes:
    """Canonical encoding of an HTTP request, as hashed by the OHTTP gateway hook.

    ``label || u64be(len(method)) || method || u64be(len(path)) || path || u64be(len(body)) || body``
    with label = b"pqchannel receipt request v1\\x00", method and path UTF-8 exactly as in the
    (decrypted) Binary HTTP request; headers are NOT covered.
    """
    out = bytearray(REQUEST_LABEL)
    for part in (method.encode("utf-8"), path.encode("utf-8"), bytes(body)):
        out += len(part).to_bytes(8, "big") + part
    return bytes(out)


def _no_duplicates(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ReceiptError("duplicate key in record")
        d[k] = v
    return d


def parse_canonical(raw: bytes) -> dict:
    """Parse one record and require that ``raw`` IS its canonical encoding (no duplicate keys, no other
    whitespace, key order or escaping). Signatures and hashes are defined over these exact bytes."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    raw = bytes(raw)
    try:
        rec = json.loads(raw, object_pairs_hook=_no_duplicates)
    except ValueError:
        raise ReceiptError("not valid JSON") from None
    if not isinstance(rec, dict):
        raise ReceiptError("record is not a JSON object")
    if canonical(rec) != raw:
        raise ReceiptError("record is not in canonical encoding")
    return rec


def to_b64url(record: dict) -> str:
    """Canonical record bytes as unpadded base64url (value of the ``pq-receipt-record`` header)."""
    return base64.urlsafe_b64encode(canonical(record)).rstrip(b"=").decode("ascii")


def from_b64url(text: str) -> bytes:
    t = text.strip()
    if not t or len(t) > 2 * MAX_LINE_BYTES or not all(c.isalnum() or c in "-_=" for c in t):
        raise ReceiptError("receipt is neither canonical JSON nor base64url")
    try:
        return base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))
    except (binascii.Error, ValueError):
        raise ReceiptError("receipt is not valid base64url") from None


def _iter_lines(f):
    """Yield (line_without_newline, had_newline, too_long) without ever loading more than MAX_LINE_BYTES+1."""
    while True:
        raw = f.readline(MAX_LINE_BYTES + 1)
        if not raw:
            return
        if len(raw) > MAX_LINE_BYTES and not raw.endswith(b"\n"):
            while True:  # skip the rest of the over-long line without keeping it
                more = f.readline(MAX_LINE_BYTES + 1)
                if not more or more.endswith(b"\n"):
                    break
            yield b"", bool(more), True
            continue
        nl = raw.endswith(b"\n")
        yield (raw[:-1] if nl else raw), nl, False


def _printable(s, what: str, max_len: int = MAX_STR) -> str:
    if not isinstance(s, str) or not s or len(s) > max_len or not all(0x20 <= ord(c) < 0x7F for c in s):
        raise ReceiptError(f"{what} must be 1..{max_len} printable ASCII characters")
    return s


def _check_meta(meta) -> dict:
    if meta is None:
        return {}
    if not isinstance(meta, dict) or len(meta) > MAX_META_KEYS:
        raise ReceiptError(f"meta must be a dict with at most {MAX_META_KEYS} entries")
    out = {_printable(k, "meta key", 64): _printable(v, "meta value") for k, v in meta.items()}
    if len(canonical(out)) > MAX_META_BYTES:
        raise ReceiptError(f"meta is larger than {MAX_META_BYTES} bytes")
    return out


def safe_meta_value(s: str) -> str:
    """Percent-encode anything that is not printable ASCII and cap the length (for paths in meta)."""
    q = quote(s, safe="/?&=%:@!$'()*+,;~-._[]") or "-"
    return q if len(q) <= MAX_STR else q[:MAX_STR - 3] + "..."


def _is_hash(v) -> bool:
    return (isinstance(v, str) and len(v) == 71 and v.startswith("sha256:")
            and all(c in "0123456789abcdef" for c in v[7:]))


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def check_structure(rec) -> str:
    """Return the record type ("receipt" or "checkpoint"); raise ReceiptError if malformed."""
    if not isinstance(rec, dict):
        raise ReceiptError("record is not a JSON object")
    kind = "checkpoint" if "type" in rec else "receipt"
    fields = _CHECKPOINT_FIELDS if kind == "checkpoint" else _RECEIPT_FIELDS
    if set(rec) != fields:
        raise ReceiptError(f"{kind} has unexpected or missing fields")
    if rec["v"] != VERSION or (kind == "checkpoint" and rec["type"] != "checkpoint"):
        raise ReceiptError("unsupported record version/type")
    if not (_is_int(rec["seq"]) and _is_int(rec["time"])):
        raise ReceiptError("seq/time must be non-negative integers")
    _printable(rec["log"], "log id", 64)
    if not (rec["prev"] == GENESIS or _is_hash(rec["prev"])):
        raise ReceiptError("prev must be 'genesis' or sha256:<hex>")
    if not isinstance(rec["sig"], str):
        raise ReceiptError("sig must be base64")
    if kind == "receipt":
        _printable(rec["subject"], "subject")
        _printable(rec["request_id"], "request_id")
        if not _is_hash(rec["digest"]):
            raise ReceiptError("digest must be sha256:<64 hex>")
        _check_meta(rec["meta"])
    else:
        if not (rec["head"] == GENESIS or _is_hash(rec["head"])) or not _is_int(rec["count"]):
            raise ReceiptError("checkpoint head/count malformed")
        if rec["head"] != rec["prev"] or rec["count"] != rec["seq"]:
            raise ReceiptError("checkpoint head/count do not match its position")
    return kind


def verify_record_signature(rec: dict, signer_pub: bytes) -> None:
    try:
        sig = base64.b64decode(rec["sig"], validate=True)
    except (binascii.Error, ValueError):
        raise InvalidSignatureError("receipt signature is not valid base64") from None
    sign.verify(signer_pub, canonical(rec, with_sig=False), sig, RECEIPT_CONTEXT)


# --------------------------------------------------------------------------- #
# Receipt object
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Receipt:
    record: dict

    @property
    def seq(self) -> int:
        return self.record["seq"]

    @property
    def hash(self) -> str:
        return record_hash(self.record)

    @property
    def kind(self) -> str:
        return self.record.get("type", "receipt")

    def to_json(self) -> str:
        return canonical(self.record).decode("ascii")

    def to_b64url(self) -> str:
        return to_b64url(self.record)

    def header_value(self) -> str:
        """Value of the ``pq-receipt`` response header: ``<seq>:sha256:<hex>``."""
        return f"{self.seq}:{self.hash}"


# --------------------------------------------------------------------------- #
# Writer
# --------------------------------------------------------------------------- #
def _read_last_line(f) -> bytes | None:
    """Last complete line of a binary file (without the newline); None if empty. Raises on a torn tail."""
    f.seek(0, os.SEEK_END)
    size = f.tell()
    if size == 0:
        return None
    f.seek(size - 1)
    if f.read(1) != b"\n":
        raise ReceiptError("log does not end with a newline (torn write?); refusing to append")
    pos = size - 1                # the final newline is at `pos`; the line is everything after the previous one
    buf = b""
    while pos > 0:
        step = min(8192, pos)
        pos -= step
        f.seek(pos)
        buf = f.read(step) + buf
        nl = buf.rfind(b"\n")
        if nl >= 0:
            return buf[nl + 1:]
        if len(buf) > MAX_LINE_BYTES:
            raise ReceiptError("last log line is too long")
    return buf


class ReceiptLog:
    """Append-only JSON Lines receipt log. Thread-safe; on POSIX also safe across processes (flock).

    On open (and whenever another process appended), the last line is parsed and its signature
    verified against ``signer.public_key``; if it does not verify, nothing is appended.
    """

    def __init__(self, path, signer, *, log_id: str | None = None, fsync: bool = True):
        self.path = Path(path)
        self.signer = signer
        self.fsync = fsync
        self._lock = threading.Lock()
        self._pub = bytes(signer.public_key)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._f = open(self.path, "a+b")
        self._seq, self._head, self._time, self._size = -1, GENESIS, 0, -1
        self._requested_id = _printable(log_id, "log id", 64) if log_id else None
        self.log_id: str | None = None  # known once the log has a record (ours or an existing one)
        try:
            with self._locked():
                self._load_tail()
        except Exception:
            self._f.close()
            raise

    # -- internals ---------------------------------------------------------- #
    def _locked(self):
        log = self

        class _Ctx:
            def __enter__(self):
                log._lock.acquire()
                if fcntl is not None:
                    try:
                        fcntl.flock(log._f.fileno(), fcntl.LOCK_EX)
                    except BaseException:
                        log._lock.release()
                        raise

            def __exit__(self, *exc):
                try:
                    if fcntl is not None:
                        fcntl.flock(log._f.fileno(), fcntl.LOCK_UN)
                finally:
                    log._lock.release()
        return _Ctx()

    def _load_tail(self) -> None:
        line = _read_last_line(self._f)
        self._size = self._f.seek(0, os.SEEK_END)
        if line is None:
            self._seq, self._head, self._time = -1, GENESIS, 0
            return
        try:
            rec = parse_canonical(line)
            check_structure(rec)
            verify_record_signature(rec, self._pub)
        except (ValueError, ReceiptError, InvalidSignatureError, InvalidKeyError):
            raise ReceiptError("the last record of the log does not verify with this signer; "
                               "refusing to append (run `pqchannel receipts verify`)") from None
        if self._requested_id is not None and rec["log"] != self._requested_id:
            raise ReceiptError("log id does not match the existing log")
        if self.log_id is not None and rec["log"] != self.log_id:
            raise ReceiptError("log id changed underneath this writer; refusing to append")
        self.log_id = rec["log"]
        self._seq, self._head, self._time = rec["seq"], record_hash(rec), rec["time"]

    def _append(self, body: dict) -> Receipt:
        with self._locked():
            if self._f.seek(0, os.SEEK_END) != self._size:  # another process appended: re-read its tail
                self._load_tail()
            if self.log_id is None:  # first record of a new log
                self.log_id = self._requested_id or os.urandom(16).hex()
            rec = dict(body, v=VERSION, log=self.log_id, seq=self._seq + 1, prev=self._head,
                       time=max(int(time.time() * 1000), self._time))  # never goes backwards
            if rec.get("type") == "checkpoint":
                rec["head"], rec["count"] = self._head, self._seq + 1
            rec["sig"] = base64.b64encode(self.signer.sign(canonical(rec, with_sig=False), RECEIPT_CONTEXT)).decode()
            line = canonical(rec) + b"\n"
            if len(line) > MAX_LINE_BYTES:
                raise ReceiptError("record too large")
            self._f.write(line)
            self._f.flush()
            if self.fsync:
                os.fsync(self._f.fileno())
            self._size += len(line)
            self._seq, self._head, self._time = rec["seq"], record_hash(rec), rec["time"]
            return Receipt(rec)

    # -- public API --------------------------------------------------------- #
    @property
    def head(self) -> str:
        return self._head

    @property
    def seq(self) -> int:
        """Sequence number of the last record (-1 for an empty log)."""
        return self._seq

    def issue(self, subject: str, request_id: str, content: bytes, meta: dict | None = None) -> Receipt:
        """Append a signed receipt for ``content`` (only its SHA-256 is stored) and return it."""
        if not isinstance(content, (bytes, bytearray, memoryview)):
            raise ReceiptError("content must be bytes")
        body = {"subject": _printable(subject, "subject"), "request_id": _printable(request_id, "request_id"),
                "digest": content_digest(content), "meta": _check_meta(meta)}
        return self._append(body)

    def checkpoint(self) -> Receipt:
        """Append and return a signed checkpoint (head hash + count). Anchor it outside this host."""
        return self._append({"type": "checkpoint"})

    def close(self) -> None:
        self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# --------------------------------------------------------------------------- #
# Verification
# --------------------------------------------------------------------------- #
@dataclass
class VerifyResult:
    count: int = 0                  # records checked (in range of `since`)
    receipts: int = 0
    checkpoints: int = 0
    lines: int = 0
    log_id: str | None = None
    first_time: int | None = None   # unix ms, of records in range
    last_time: int | None = None
    head: str = GENESIS             # hash of the last record in the file
    last_seq: int = -1
    errors: list = field(default_factory=list)  # [(line_number, message)]

    @property
    def ok(self) -> bool:
        return not self.errors

    def to_dict(self) -> dict:
        return {"ok": self.ok, "count": self.count, "receipts": self.receipts, "checkpoints": self.checkpoints,
                "lines": self.lines, "log": self.log_id, "first_time": self.first_time,
                "last_time": self.last_time, "head": self.head, "last_seq": self.last_seq,
                "errors": [{"line": ln, "error": msg} for ln, msg in self.errors]}


def _to_ms(since) -> int | None:
    if since is None:
        return None
    if isinstance(since, (int, float)) and not isinstance(since, bool):
        return int(since)
    if isinstance(since, str):
        since = datetime.fromisoformat(since.replace("Z", "+00:00"))
    if isinstance(since, datetime):
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        return int(since.timestamp() * 1000)
    raise ReceiptError("since must be ISO 8601, datetime or unix ms")


def verify_log(path, signer_pub: bytes, *, since=None, expect_head: str | None = None,
               checkpoint: dict | str | None = None, time_tolerance_ms: int = 2000) -> VerifyResult:
    """Verify a whole log file. Never raises for bad content: problems go to ``result.errors``.

    Every line, from genesis, is checked: exact canonical encoding (no duplicate keys / re-encoding),
    structure, one log id, seq = previous + 1 (first = 0), prev = hash(previous record) (first =
    "genesis"), time not going backwards by more than ``time_tolerance_ms``, and the signature
    (context ``pqchannel receipt v1``) with the pinned key.

    * ``since`` only selects which records are counted/reported (count, first/last time); it never
      skips a check. No record at or after ``since`` is an error.
    * ``expect_head``: a record with this hash must still exist (detects tail truncation below it).
    * ``checkpoint``: a signed checkpoint record (dict or canonical JSON) that must verify and be present.
    * ``head`` is the hash of the last record that passed every check (``genesis`` if none).
    """
    res = VerifyResult()
    try:
        since_ms = _to_ms(since)
    except (ValueError, ReceiptError):
        res.errors.append((0, "since must be ISO 8601, datetime or unix ms"))
        return res
    anchors: dict[str, str] = {}
    if expect_head is not None:
        if not _is_hash(expect_head):
            res.errors.append((0, "expected head must be sha256:<64 hex>"))
        anchors[expect_head] = "expected head"
    if checkpoint is not None:
        try:
            cp = (parse_canonical(checkpoint.strip()) if isinstance(checkpoint, (str, bytes))
                  else dict(checkpoint))
            if check_structure(cp) != "checkpoint":
                raise ReceiptError("not a checkpoint record")
            verify_record_signature(cp, signer_pub)
            anchors[record_hash(cp)] = f"checkpoint seq {cp['seq']}"
        except (ValueError, ReceiptError, InvalidSignatureError, InvalidKeyError) as exc:
            res.errors.append((0, f"checkpoint file invalid: {type(exc).__name__}"))
    prev_hash, prev_seq, prev_time, known = GENESIS, -1, None, True
    found = set()
    try:
        f = open(path, "rb")
    except OSError as exc:
        res.errors.append((0, f"cannot open log: {type(exc).__name__}"))
        return res
    with f:
        for ln, (raw, had_nl, too_long) in enumerate(_iter_lines(f), 1):
            res.lines = ln
            if not had_nl:
                res.errors.append((ln, "malformed line: missing newline (torn write)"))
            try:
                if too_long:
                    raise ReceiptError("line too long")
                rec = parse_canonical(raw)
                kind = check_structure(rec)
            except ReceiptError as exc:
                res.errors.append((ln, f"malformed line: {exc}"))
                known = False  # chain position unknown; resync on the next good record
                continue
            n_err = len(res.errors)
            h = record_hash(rec)
            if res.log_id is None:
                res.log_id = rec["log"]
            elif rec["log"] != res.log_id:
                res.errors.append((ln, "log id differs from the first record"))
            seq = rec["seq"]
            if known:
                if seq == prev_seq:
                    res.errors.append((ln, f"duplicate seq {seq}"))
                elif seq < prev_seq:
                    res.errors.append((ln, f"seq goes backwards ({seq} after {prev_seq})"))
                elif seq != prev_seq + 1:
                    res.errors.append((ln, f"seq gap: expected {prev_seq + 1}, found {seq}"))
                if rec["prev"] != prev_hash:
                    res.errors.append((ln, "broken chain: prev does not match the previous record"))
            else:
                res.errors.append((ln, "chain cannot be checked after a malformed line"))
            if prev_time is not None and rec["time"] < prev_time - time_tolerance_ms:
                res.errors.append((ln, "time goes backwards beyond tolerance"))
            try:
                verify_record_signature(rec, signer_pub)
            except (InvalidSignatureError, InvalidKeyError):
                res.errors.append((ln, "bad signature"))
            if len(res.errors) == n_err:
                res.head, res.last_seq = h, seq  # only fully verified records become the head
                if h in anchors:
                    found.add(h)
            if since_ms is None or rec["time"] >= since_ms:
                res.count += 1
                res.receipts += kind == "receipt"
                res.checkpoints += kind == "checkpoint"
                res.first_time = rec["time"] if res.first_time is None else res.first_time
                res.last_time = rec["time"]
            prev_hash, prev_seq, prev_time, known = h, seq, rec["time"], True
    for h, what in anchors.items():
        if h not in found and _is_hash(h):
            res.errors.append((res.lines, f"{what} not found as a valid record in the log (truncated or rewritten)"))
    if since_ms is not None and res.count == 0:
        res.errors.append((res.lines, "no records at or after --since"))
    return res


def verify_receipt(receipt_json, signer_pub: bytes, content: bytes | None = None) -> Receipt:
    """Verify one receipt held by a device. Raises InvalidSignatureError / ReceiptError on failure.

    ``receipt_json``: the canonical JSON record (str/bytes, one trailing newline allowed), its base64url
    form (the gateway's ``pq-receipt-record`` header), or an already parsed dict. Text input must be
    byte-for-byte canonical. With ``content``, also checks that the digest is sha256(content); for
    receipts issued by the OHTTP gateway, pass ``request_content(method, path, body)``.
    """
    if isinstance(receipt_json, (str, bytes, bytearray)):
        raw = receipt_json.encode("utf-8") if isinstance(receipt_json, str) else bytes(receipt_json)
        if len(raw) > 2 * MAX_LINE_BYTES:
            raise ReceiptError("receipt too large")
        raw = raw[:-2] if raw.endswith(b"\r\n") else raw[:-1] if raw.endswith(b"\n") else raw
        if not raw.lstrip().startswith(b"{"):
            raw = from_b64url(raw.decode("ascii", "replace"))
        rec = parse_canonical(raw)
    elif isinstance(receipt_json, dict):
        rec = dict(receipt_json)
    else:
        raise ReceiptError("receipt must be JSON text, base64url or a dict")
    check_structure(rec)
    verify_record_signature(rec, signer_pub)
    if content is not None:
        if rec.get("type") == "checkpoint":
            raise ReceiptError("a checkpoint has no content digest")
        if content_digest(content) != rec["digest"]:
            raise ReceiptError("content does not match the receipt digest")
    return Receipt(rec)


def read_record(path, seq: int) -> Receipt | None:
    """Return the (unverified) record with this seq, or None. Skips malformed and over-long lines."""
    with open(path, "rb") as f:
        for raw, _nl, too_long in _iter_lines(f):
            if too_long:
                continue
            try:
                rec = json.loads(raw, object_pairs_hook=_no_duplicates)
            except (ValueError, ReceiptError):
                continue
            if isinstance(rec, dict) and rec.get("seq") == seq:
                return Receipt(rec)
    return None
