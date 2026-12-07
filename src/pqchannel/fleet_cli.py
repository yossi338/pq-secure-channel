"""``pqchannel fleet`` - fleet-wide algorithm switch with a drill (see docs/FLEET.md).

    pqchannel fleet policy   --fleet F --serial N --mode pq --kem ML-KEM-1024 --sig ML-DSA-87 --drill \
                             --signer signer.json --out policy.json
    pqchannel fleet apply    --policy policy.json --pin signer.pub.json --device-id D --state state.json \
                             [--device-key dev.json] --report-out r.json
    pqchannel fleet report   --policy policy.json --reports DIR [--expect devices.txt] \
                             [--device-pubs devices.json] --signer signer.json --out drill.json [--html drill.html]
    pqchannel fleet switch   --fleet F --mode pq --drill --simulate 50 --signer signer.json --out-dir DIR
    pqchannel fleet verify-drill --drill drill.json --pin signer.pub.json
"""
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


def _signer_args(x):
    x.add_argument("--signer", help="control-plane signer key file (dev)")
    x.add_argument("--signer-env", help="env var holding the base64 signer key (or VAR_FILE)")
    x.add_argument("--signer-cmd", help="external HSM/KMS signing command (stdin message, stdout base64 sig)")
    x.add_argument("--signer-pub", help="public key file of the external signer")


def _policy_args(x, serial_required=True):
    from .config import KEM_PARAMS, MODES, SIG_PARAMS

    x.add_argument("--fleet", required=True)
    if serial_required:
        x.add_argument("--serial", type=int, required=True, help="monotonic policy serial (> last one)")
    else:
        x.add_argument("--serial", type=int, default=1)
    x.add_argument("--mode", default="pq", choices=MODES)
    x.add_argument("--kem", default="ML-KEM-1024", choices=KEM_PARAMS)
    x.add_argument("--sig", default="ML-DSA-87", choices=SIG_PARAMS)
    x.add_argument("--drill", action="store_true", help="mark the policy as a crypto-agility drill")
    x.add_argument("--valid-days", type=float, default=7)
    x.add_argument("--not-before", type=int, help="unix time from which devices apply it (default: now)")
    x.add_argument("--signers", action="append", metavar="PUB_JSON",
                   help="control-plane .pub.json devices trust from this policy on (repeatable): list the "
                        "current and next key to rotate, leave a key out to revoke it")


def fleet_defaults_step() -> int:
    from .fleet import DEFAULT_MAX_SERIAL_STEP
    return DEFAULT_MAX_SERIAL_STEP


def _write(path, data: bytes | str) -> None:
    from pathlib import Path

    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)


def _fail(exc) -> None:
    sys.exit(f"error: {getattr(exc, 'code', type(exc).__name__)}: {exc}")


def _make_policy(a):
    from . import fleet
    from .signers import load_public

    signers = [load_public(f) for f in a.signers] if getattr(a, "signers", None) else None
    return fleet.make_policy(a.fleet, a.serial, a.mode, a.kem, a.sig, drill=a.drill, not_before=a.not_before,
                             valid_days=a.valid_days, signers=signers)


def cmd_policy(a):
    from pathlib import Path

    from . import fleet
    from .errors import PQCError

    try:
        p = _make_policy(a)
        if a.previous:
            prev = fleet.parse_policy(Path(a.previous).read_bytes())
            if p.serial <= prev.serial:
                sys.exit(f"error: serial {p.serial} must be greater than the previous serial {prev.serial}")
            for w in fleet.downgrade_warnings(prev.settings(), p.settings()):
                print(f"WARNING: {w} (explicit downgrade, serial {p.serial})", file=sys.stderr)
        elif p.mode == "off":
            print("WARNING: mode off: post-quantum protection is DISABLED", file=sys.stderr)
        blob = p.sign(_signer(a))
    except (PQCError, OSError) as exc:
        _fail(exc)
    _write(a.out, blob)
    print(f"policy {a.out}: fleet={p.fleet} serial={p.serial} {p.mode}/{p.kem}/{p.sig} drill={p.drill} "
          f"digest={p.digest()[:16]}")


def cmd_apply(a):
    from pathlib import Path

    from . import fleet
    from .errors import PQCError
    from .signers import LocalSigner, load_public

    try:
        pin = [load_public(f) for f in a.pin]
        key = LocalSigner.load(a.device_key) if a.device_key else None
        fleet_name = a.fleet
        if fleet_name is None and not Path(a.state).exists():
            fleet_name = fleet.parse_policy(Path(a.policy).read_bytes()).fleet
            print(f"note: no state yet; enrolling in fleet {fleet_name!r} named by the (still to be verified) "
                  f"policy. Pass --fleet to pin it.", file=sys.stderr)
        agent = fleet.DeviceAgent(a.device_id, a.state, pin, key, fleet=fleet_name,
                                  fail_checks=a.inject_failure or (), min_serial=a.min_serial,
                                  max_policy_age_without_state=a.max_age_without_state or None,
                                  max_serial_step=a.max_serial_step or None)
        r = agent.apply(Path(a.policy).read_bytes())
    except (PQCError, OSError, ValueError, KeyError) as exc:
        _fail(exc)
    if a.report_out:
        _write(a.report_out, agent.last_report_blob)
    for w in r.warnings:
        print(f"WARNING: {w}", file=sys.stderr)
    status = "applied" if r.ok else f"REJECTED ({r.error})"
    print(f"{a.device_id}: {status}; in effect: serial {agent.serial} "
          f"{agent.state['mode']}/{agent.state['kem']}/{agent.state['sig']}")
    if not r.ok:
        sys.exit(2)


def _read_lines(path):
    from pathlib import Path

    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def _summary(drill: dict) -> str:
    t = drill["totals"]
    keys = ("expected", "applied", "failed", "missing", "invalid_signature", "wrong_serial", "duplicate",
            "malformed", "unexpected")
    return ", ".join(f"{k}={t[k]}" for k in keys if t.get(k) is not None) + f", success_rate={t['success_rate']}"


def cmd_report(a):
    from pathlib import Path

    from . import fleet
    from .errors import PQCError
    from .signers import fingerprint

    try:
        signer = _signer(a)
        reports = [p.read_bytes() for p in sorted(Path(a.reports).glob("*.json"))]
        pubs = json.loads(Path(a.device_pubs).read_text()) if a.device_pubs else None
        expected = _read_lines(a.expect) if a.expect else None
        blob = fleet.aggregate(Path(a.policy).read_bytes(), reports, signer, pubs, expected)
        drill = fleet.verify_drill(blob, signer.public_key)
    except (PQCError, OSError, ValueError) as exc:
        _fail(exc)
    _write(a.out, blob)
    if a.html:
        _write(a.html, fleet.render_html(drill, fingerprint(signer.public_key)))
    print(f"drill report {a.out}: {_summary(drill)}")
    if not drill["reports_authenticated"]:
        print("WARNING: device reports were not authenticated (no --device-pubs)", file=sys.stderr)


def cmd_switch(a):
    from pathlib import Path

    from . import fleet
    from .errors import PQCError
    from .signers import fingerprint, public_record

    out = Path(a.out_dir)
    try:
        signer = _signer(a)
        p = _make_policy(a)
        blob = p.sign(signer)
        _write(out / "policy.json", blob)
        _write(out / "signer.pub.json", json.dumps(public_record(signer.public_key), indent=2) + "\n")
        sim = fleet.simulate(blob, signer.public_key, a.simulate, a.failure_rate, a.seed, drop_rate=a.drop_rate,
                             state_dir=out / "state")
        for dev, agent in zip(sim.expected, sim.agents):
            if agent.last_report_blob in sim.reports:
                _write(out / "reports" / f"{dev}.json", agent.last_report_blob)
        _write(out / "devices.json", json.dumps(sim.device_pubs, indent=2, sort_keys=True) + "\n")
        _write(out / "devices.txt", "\n".join(sim.expected) + "\n")
        drill_blob = fleet.aggregate(blob, sim.reports, signer, sim.device_pubs, sim.expected)
        drill = fleet.verify_drill(drill_blob, signer.public_key)
    except (PQCError, OSError, ValueError) as exc:
        _fail(exc)
    _write(out / "drill.json", drill_blob)
    _write(out / "drill.html", fleet.render_html(drill, fingerprint(signer.public_key)))
    print(f"policy serial {p.serial} -> {p.mode}/{p.kem}/{p.sig} on {a.simulate} simulated devices")
    print(f"drill: {_summary(drill)}")
    print(f"wrote {out}/policy.json, reports/, devices.json, drill.json, drill.html")


def cmd_verify_drill(a):
    from pathlib import Path

    from . import fleet
    from .errors import PQCError
    from .signers import load_public

    try:
        drill = fleet.verify_drill(Path(a.drill).read_bytes(), load_public(a.pin))
    except (PQCError, OSError, ValueError, KeyError) as exc:
        _fail(exc)
    tgt = drill["target"]
    print(f"OK: drill report signature valid; fleet {drill['fleet']} serial {drill['serial']} "
          f"-> {tgt['mode']}/{tgt['kem']}/{tgt['sig']}")
    print(_summary(drill))


def add_cli(sub) -> None:
    f = sub.add_parser("fleet", help="crypto-agility: signed fleet-wide algorithm switch with a drill report")
    fs = f.add_subparsers(dest="fleet_cmd", required=True)

    p = fs.add_parser("policy", help="sign a fleet policy (mode / KEM / signature params)")
    _policy_args(p)
    p.add_argument("--previous", help="previous policy.json: check serial and warn on downgrades")
    p.add_argument("--out", default="policy.json")
    _signer_args(p)
    p.set_defaults(func=cmd_policy)

    ap = fs.add_parser("apply", help="device: verify, self-test and apply a policy; write a signed report")
    ap.add_argument("--policy", required=True)
    ap.add_argument("--pin", required=True, action="append",
                    help="control-plane signer .pub.json pinned on the device (repeatable: current and next)")
    ap.add_argument("--device-id", required=True)
    ap.add_argument("--state", required=True, help="device state file (created 0600 on first apply)")
    ap.add_argument("--fleet", help="fleet this device belongs to (default: from the state file)")
    ap.add_argument("--device-key", help="device signing key file (signer-keygen format) to sign the report")
    ap.add_argument("--report-out", help="where to write the device report")
    ap.add_argument("--min-serial", type=int, default=0,
                    help="provisioned serial floor: never accept a policy with serial <= this")
    ap.add_argument("--max-age-without-state", type=int, default=24 * 3600, metavar="SECONDS",
                    help="with no state file yet, reject policies issued longer ago (0 = no limit)")
    ap.add_argument("--max-serial-step", type=int, default=fleet_defaults_step(),
                    help="reject a policy whose serial skips further ahead than this (0 = no limit)")
    ap.add_argument("--inject-failure", action="append", metavar="CHECK",
                    help="force a self-test check to fail (drill / testing)")
    ap.set_defaults(func=cmd_apply)

    r = fs.add_parser("report", help="control plane: aggregate device reports into a signed drill report")
    r.add_argument("--policy", required=True)
    r.add_argument("--reports", required=True, help="directory of device report *.json")
    r.add_argument("--expect", help="text file of expected device ids (one per line)")
    r.add_argument("--device-pubs", help='JSON {"device_id": "<base64 public key>"} to authenticate reports')
    r.add_argument("--out", default="drill.json")
    r.add_argument("--html", help="also write a self-contained HTML view")
    _signer_args(r)
    r.set_defaults(func=cmd_report)

    s = fs.add_parser("switch", help="one-shot demo: policy + simulated devices + signed drill report")
    _policy_args(s, serial_required=False)
    s.add_argument("--simulate", type=int, required=True, metavar="N", help="number of simulated devices")
    s.add_argument("--failure-rate", type=float, default=0.0)
    s.add_argument("--drop-rate", type=float, default=0.0, help="fraction of reports that never arrive")
    s.add_argument("--seed", type=int)
    s.add_argument("--out-dir", required=True)
    _signer_args(s)
    s.set_defaults(func=cmd_switch)

    v = fs.add_parser("verify-drill", help="verify a signed drill report against the pinned signer")
    v.add_argument("--drill", required=True)
    v.add_argument("--pin", required=True)
    v.set_defaults(func=cmd_verify_drill)
