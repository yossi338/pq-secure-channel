"""`pqchannel receipts ...` - verify, inspect and checkpoint signed receipt logs (see docs/RECEIPTS.md)."""
from __future__ import annotations

import json
import sys


def _signer(a):
    from .signers import CommandSigner, EnvSigner, LocalSigner, load_public

    if a.signer_cmd:
        if not a.signer_pub:
            sys.exit("error: --signer-cmd needs --signer-pub (the HSM key's public key file)")
        return CommandSigner(a.signer_cmd, load_public(a.signer_pub))
    if a.signer_env:
        return EnvSigner(a.signer_env)
    if a.signer:
        return LocalSigner.load(a.signer)
    sys.exit("error: give --signer FILE, --signer-env VAR or --signer-cmd CMD --signer-pub FILE")


def _pin(path):
    from .signers import load_public

    try:
        return load_public(path)
    except (OSError, ValueError, KeyError, TypeError):
        sys.exit(f"error: cannot load signer public key from {path}")


def _iso(ms):
    if ms is None:
        return "-"
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat(timespec="milliseconds")


def cmd_verify(a):
    from .receipts import verify_log
    from .signers import fingerprint

    pub = _pin(a.pin)
    cp = None
    if a.checkpoint:
        try:
            with open(a.checkpoint) as f:
                cp = f.read()
        except OSError:
            sys.exit(f"error: cannot read checkpoint file {a.checkpoint}")
    try:
        res = verify_log(a.log, pub, since=a.since, expect_head=a.expect_head, checkpoint=cp,
                         time_tolerance_ms=a.time_tolerance_ms)
    except ValueError:
        sys.exit("error: --since must be ISO 8601, e.g. 2026-01-31T00:00:00Z")
    if a.json:
        print(json.dumps(dict(res.to_dict(), signer_fingerprint=fingerprint(pub)), indent=2))
    else:
        print(f"log        : {a.log} (id {res.log_id or '-'})")
        print(f"signer     : {fingerprint(pub)}")
        print(f"records    : {res.count} checked ({res.receipts} receipts, {res.checkpoints} checkpoints), "
              f"{res.lines} lines")
        print(f"time range : {_iso(res.first_time)} .. {_iso(res.last_time)}")
        print(f"head       : {res.head} (seq {res.last_seq})")
        for ln, msg in res.errors:
            print(f"ERROR line {ln}: {msg}")
        print("OK" if res.ok else f"FAILED ({len(res.errors)} error(s))")
        if res.ok and not (a.expect_head or a.checkpoint):
            print("note: without --expect-head/--checkpoint, truncation of the end of the log is not detectable")
    sys.exit(0 if res.ok else 1)


def cmd_show(a):
    from .receipts import read_record

    try:
        r = read_record(a.log, a.seq)
    except OSError:
        sys.exit(f"error: cannot read {a.log}")
    if r is None:
        sys.exit(f"error: no record with seq {a.seq}")
    print(json.dumps(dict(r.record, _hash=r.hash), indent=2, sort_keys=True))
    print("(not verified; use `pqchannel receipts verify` / `verify-one`)", file=sys.stderr)


def cmd_checkpoint(a):
    from .errors import PQCError
    from .receipts import ReceiptLog

    try:
        with ReceiptLog(a.log, _signer(a)) as log:
            cp = log.checkpoint()
    except PQCError as exc:
        sys.exit(f"error: {exc}")
    except OSError as exc:
        sys.exit(f"error: cannot open log: {type(exc).__name__}")
    text = cp.to_json() + "\n"
    if a.out:
        with open(a.out, "w") as f:
            f.write(text)
        print(f"checkpoint seq {cp.seq}, head {cp.record['head']} -> {a.out}", file=sys.stderr)
        print(f"checkpoint hash {cp.hash}; anchor this file outside the log host", file=sys.stderr)
    else:
        sys.stdout.write(text)


def cmd_verify_one(a):
    from .errors import PQCError
    from .receipts import request_content, verify_receipt

    pub = _pin(a.pin)
    try:
        with open(a.receipt, "rb") as f:
            text = f.read()
        content = None
        if a.content_file:
            with open(a.content_file, "rb") as f:
                content = f.read()
            if a.http_method or a.http_path:
                if not (a.http_method and a.http_path):
                    sys.exit("error: --http-method and --http-path go together")
                content = request_content(a.http_method, a.http_path, content)
    except OSError as exc:
        sys.exit(f"error: cannot read input file: {type(exc).__name__}")
    try:
        r = verify_receipt(text, pub, content)
    except PQCError as exc:
        print(f"INVALID: {exc}")
        sys.exit(1)
    rec = r.record
    who = rec.get("subject", "(checkpoint)")
    print(f"VALID {r.kind} seq {r.seq} log {rec['log']} time {_iso(rec['time'])} subject {who}")
    print(f"hash {r.hash}" + ("; content matches digest" if content is not None else "; content not checked"))


def add_cli(sub) -> None:
    p = sub.add_parser("receipts", help="signed receipts: verify / show / checkpoint receipt logs")
    rs = p.add_subparsers(dest="receipts_cmd", required=True)

    v = rs.add_parser("verify", help="verify a whole receipt log (exit 0 = valid, 1 = problems)")
    v.add_argument("--log", required=True)
    v.add_argument("--pin", required=True, help="signer public key file (*.pub.json)")
    v.add_argument("--since", help="only check signatures of records from this ISO 8601 time on")
    v.add_argument("--expect-head", help="sha256:<hex> anchored earlier; must still be in the log")
    v.add_argument("--checkpoint", help="signed checkpoint file anchored earlier; must still be in the log")
    v.add_argument("--time-tolerance-ms", type=int, default=2000)
    v.add_argument("--json", action="store_true")
    v.set_defaults(func=cmd_verify)

    s = rs.add_parser("show", help="print one record by sequence number")
    s.add_argument("--log", required=True)
    s.add_argument("--seq", type=int, required=True)
    s.set_defaults(func=cmd_show)

    c = rs.add_parser("checkpoint", help="append a signed checkpoint (anchor its output externally)")
    c.add_argument("--log", required=True)
    c.add_argument("--out", help="write the checkpoint record here (default: stdout)")
    c.add_argument("--signer", help="local signer key file (dev)")
    c.add_argument("--signer-env", help="env var holding the base64 signer key (or VAR_FILE)")
    c.add_argument("--signer-cmd", help="external HSM/KMS signing command (stdin message, stdout base64 sig)")
    c.add_argument("--signer-pub", help="public key file of the external signer")
    c.set_defaults(func=cmd_checkpoint)

    o = rs.add_parser("verify-one", help="verify a single receipt (e.g. held by a device)")
    o.add_argument("--receipt", required=True,
                   help="file with the canonical JSON record or its base64url form (pq-receipt-record header)")
    o.add_argument("--pin", required=True)
    o.add_argument("--content-file", help="check the digest against this content")
    o.add_argument("--http-method", help="with --http-path: content-file is the body of a gateway request")
    o.add_argument("--http-path")
    o.set_defaults(func=cmd_verify_one)
