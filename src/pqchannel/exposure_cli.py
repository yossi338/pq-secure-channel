"""`pqchannel exposure ...` commands: `scan` (exposure map report) and `init` (write the flows template).

Exit codes of `scan`: 0 = no EXPOSED_AT_INTERMEDIARY / HNDL_RISK flows, 2 = at least one, 1 = input error.
"""
from __future__ import annotations

import sys


def _fail(msg: str) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def cmd_exposure_scan(a) -> None:
    from functools import partial

    from .errors import PQCError
    from .exposure import STATUSES, load, render, scan
    from .tlscheck import probe

    try:
        doc = load(a.flows)
        report = scan(doc, probe=a.probe, prober=partial(probe, openssl=a.openssl, timeout=a.timeout))
        out = render(report, a.format)
    except PQCError as exc:
        _fail(str(exc))
        return
    if a.out:
        try:
            with open(a.out, "w", encoding="utf-8") as fh:
                fh.write(out)
        except OSError as exc:
            _fail(f"cannot write {a.out}: {exc.strerror}")
            return
        c = report.counts
        print(f"wrote {a.format} report to {a.out}: " + ", ".join(f"{s}={c[s]}" for s in STATUSES))
    else:
        sys.stdout.write(out)
    sys.exit(report.exit_code)


def cmd_exposure_init(a) -> None:
    from .errors import PQCError
    from .exposure import write_template

    try:
        path = write_template(a.path, force=a.force)
    except PQCError as exc:
        _fail(str(exc))
        return
    print(f"wrote flows template to {path}; edit it, then run: pqchannel exposure scan {path}")


def add_cli(sub) -> None:
    ex = sub.add_parser("exposure", help="exposure map: where is each data flow exposed (TLS termination, no PQ)?")
    es = ex.add_subparsers(dest="exposure_cmd", required=True)

    sc = es.add_parser("scan", help="classify the flows in a flows file and write a report")
    sc.add_argument("flows", help="flows file (.toml or .json); see `pqchannel exposure init`")
    sc.add_argument("--format", choices=["text", "json", "html"], default="text")
    sc.add_argument("--out", help="write the report to this file instead of stdout")
    sc.add_argument("--probe", action="store_true",
                    help='probe hops with pq_tls = "probe" for X25519MLKEM768 (needs OpenSSL 3.5+, network)')
    sc.add_argument("--openssl", default="openssl", help="openssl binary used by --probe")
    sc.add_argument("--timeout", type=float, default=15.0, help="per-endpoint probe timeout in seconds")
    sc.set_defaults(func=cmd_exposure_scan)

    it = es.add_parser("init", help="write an example flows file to start from")
    it.add_argument("path", nargs="?", default="flows.toml")
    it.add_argument("--force", action="store_true", help="overwrite an existing file")
    it.set_defaults(func=cmd_exposure_init)
