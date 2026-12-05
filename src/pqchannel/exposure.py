"""
Exposure map: for each data flow, where is the data exposed?

Reads a flows file (TOML or JSON) describing data flows as ordered hop chains, and classifies each
flow as one of

PROTECTED               e2e != "none": pqchannel protects the payload end to end, intermediaries only
                        see ciphertext. Non-PQ TLS links are reported as "metadata only".
EXPOSED_AT_INTERMEDIARY no e2e and some hop between origin and destination terminates TLS, so it sees
                        (and could log, copy or leak) the plaintext.
HNDL_RISK               no e2e and some TLS link does not use hybrid PQ key exchange: recorded traffic
                        can be decrypted later by a quantum attacker (harvest-now-decrypt-later).
UNKNOWN                 no e2e, no intermediary termination and no known non-PQ link, but the PQ status
                        of at least one link is unknown (not declared, not probed, or probe inconclusive).
TRANSPORT_OK            no e2e, every link uses hybrid PQ TLS and only the destination terminates TLS.

Precedence when e2e is "none": EXPOSED_AT_INTERMEDIARY > HNDL_RISK > UNKNOWN > TRANSPORT_OK (all
findings are still listed). See docs/EXPOSURE.md for the model and its limitations.

This is a modelling / reporting aid (prototype, not externally reviewed): the result is only as good
as the inventory in the flows file.
"""
from __future__ import annotations

import datetime as _dt
import html
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .errors import ConfigurationError

SCHEMA_VERSION = 1

E2E_MODES = ("none", "pqc2", "session", "envelope")
HOP_KINDS = ("client", "cdn", "waf", "lb", "broker", "gateway", "backend", "other")
PQ_VALUES = (True, False, "probe", "unknown")

PROTECTED = "PROTECTED"
EXPOSED = "EXPOSED_AT_INTERMEDIARY"
HNDL = "HNDL_RISK"
UNKNOWN = "UNKNOWN"
TRANSPORT_OK = "TRANSPORT_OK"
STATUSES = (EXPOSED, HNDL, UNKNOWN, TRANSPORT_OK, PROTECTED)
FAILING = (EXPOSED, HNDL)

SEVERITIES = ("info", "low", "medium", "high", "critical")
BASE_SEVERITY = {EXPOSED: "high", HNDL: "medium", UNKNOWN: "low", TRANSPORT_OK: "info", PROTECTED: "info"}
SENSITIVE_CLASSES = frozenset({
    "health", "medical", "phi", "financial", "payment", "pci", "banking", "pii", "personal", "biometric",
    "genetic", "government", "classified", "secret", "legal", "credentials", "children", "location",
})
LONG_RETENTION_YEARS = 10

_FLOW_KEYS = {"name", "data_class", "retention_years", "e2e", "hops"}
_HOP_KEYS = {"name", "kind", "endpoint", "terminates_tls", "pq_tls"}
_TOP_KEYS = {"version", "title", "flows"}
_ENDPOINT_RE = re.compile(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_][A-Za-z0-9._-]*):([0-9]{1,5})$")
_MAX_STR = 200

# ---------------------------------------------------------------------------------------------------
# canonical template (examples/flows.example.toml must be byte-identical; a test checks this)
# ---------------------------------------------------------------------------------------------------

TEMPLATE = """\
# pqchannel exposure map - flows file (template written by `pqchannel exposure init`)
#
# One [[flows]] entry per data flow; its [[flows.hops]] are listed IN ORDER from the origin
# (first hop, e.g. the device or app) to the destination (last hop, the service that uses the data).
#
#   name            free text, unique per flow
#   data_class      optional, e.g. "health", "financial", "pii", "telemetry", "public"
#   retention_years optional, how long the data stays sensitive (>= 10 raises the severity)
#   e2e             end-to-end protection on top of TLS: "none", "pqc2", "session" or "envelope"
#
# Each hop:
#   name            free text
#   kind            client | cdn | waf | lb | broker | gateway | backend | other
#   endpoint        optional "host:port" this hop listens on (needed for pq_tls = "probe")
#   terminates_tls  true if TLS ends here (the hop sees plaintext unless e2e is used);
#                   false for pass-through (L4) boxes. The first hop (origin) is always false.
#   pq_tls          does the TLS link INTO this hop use hybrid X25519MLKEM768?
#                   true | false | "probe" (check with `exposure scan --probe`) | "unknown"
#                   On the first hop it means: does the origin OFFER X25519MLKEM768?
#
# The values below are illustrative; replace them with your own inventory.

title = "Example exposure map"

[[flows]]
name = "Smart-meter telemetry"
data_class = "energy-usage"
retention_years = 10
e2e = "none"

  [[flows.hops]]
  name = "smart meter"
  kind = "client"
  terminates_tls = false
  pq_tls = false

  [[flows.hops]]
  name = "MQTT broker"
  kind = "broker"
  endpoint = "mqtt.example.com:8883"
  terminates_tls = true
  pq_tls = "probe"

  [[flows.hops]]
  name = "telemetry ingest"
  kind = "backend"
  terminates_tls = true
  pq_tls = false

[[flows]]
name = "Mobile app API"
data_class = "health"
retention_years = 25
e2e = "none"

  [[flows.hops]]
  name = "mobile app"
  kind = "client"
  terminates_tls = false
  pq_tls = true

  [[flows.hops]]
  name = "CDN edge"
  kind = "cdn"
  endpoint = "app.example.com:443"
  terminates_tls = true
  pq_tls = "probe"

  [[flows.hops]]
  name = "WAF"
  kind = "waf"
  terminates_tls = true
  pq_tls = "unknown"

  [[flows.hops]]
  name = "API service"
  kind = "backend"
  terminates_tls = true
  pq_tls = false

[[flows]]
name = "Partner B2B API"
data_class = "financial"
retention_years = 7
e2e = "pqc2"

  [[flows.hops]]
  name = "partner system"
  kind = "client"
  terminates_tls = false
  pq_tls = false

  [[flows.hops]]
  name = "API gateway"
  kind = "gateway"
  endpoint = "partners.example.com:443"
  terminates_tls = true
  pq_tls = false

  [[flows.hops]]
  name = "pqchannel gateway + orders service"
  kind = "backend"
  terminates_tls = true
  pq_tls = true

[[flows]]
name = "Internal reporting service"
data_class = "internal"
e2e = "none"

  [[flows.hops]]
  name = "reporting job"
  kind = "client"
  terminates_tls = false
  pq_tls = true

  [[flows.hops]]
  name = "L4 load balancer"
  kind = "lb"
  terminates_tls = false
  pq_tls = "unknown"

  [[flows.hops]]
  name = "reporting DB API"
  kind = "backend"
  endpoint = "reports.internal.example:8443"
  terminates_tls = true
  pq_tls = true
"""

# ---------------------------------------------------------------------------------------------------
# model + validation
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Hop:
    name: str
    kind: str
    terminates_tls: bool
    pq_tls: bool | str  # True | False | "probe" | "unknown"
    endpoint: str | None = None


@dataclass(frozen=True)
class Flow:
    name: str
    e2e: str
    hops: tuple[Hop, ...]
    data_class: str | None = None
    retention_years: float | None = None


@dataclass(frozen=True)
class FlowsDoc:
    flows: tuple[Flow, ...]
    title: str | None = None


def _short(value: Any) -> str:
    r = repr(value)
    return r if len(r) <= 60 else r[:57] + "..."


def _str(value: Any, where: str, *, required: bool = True) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ConfigurationError(f"{where}: expected a non-empty string, got {_short(value)}")
    if len(value) > _MAX_STR:
        raise ConfigurationError(f"{where}: string longer than {_MAX_STR} characters")
    return value.strip()


def _hop(raw: Any, where: str, index: int, last: int) -> Hop:
    if not isinstance(raw, dict):
        raise ConfigurationError(f"{where}: each hop must be a table/object")
    extra = set(raw) - _HOP_KEYS
    if extra:
        raise ConfigurationError(f"{where}: unknown key(s) {', '.join(sorted(map(str, extra)))}; "
                                 f"allowed: {', '.join(sorted(_HOP_KEYS))}")
    for key in ("name", "kind", "terminates_tls", "pq_tls"):
        if key not in raw:
            raise ConfigurationError(f"{where}: missing required key {key!r}")
    name = _str(raw["name"], f"{where}.name")
    where = f"{where} ({name!r})"
    kind = raw["kind"]
    if kind not in HOP_KINDS:
        raise ConfigurationError(f"{where}.kind: {_short(kind)} is not one of {', '.join(HOP_KINDS)}")
    term = raw["terminates_tls"]
    if not isinstance(term, bool):
        raise ConfigurationError(f"{where}.terminates_tls: expected true or false, got {_short(term)}")
    pq = raw["pq_tls"]
    if not (isinstance(pq, bool) or pq in ("probe", "unknown")):
        raise ConfigurationError(f"{where}.pq_tls: expected true, false, \"probe\" or \"unknown\", got {_short(pq)}")
    endpoint = raw.get("endpoint")
    if endpoint is not None:
        endpoint = _str(endpoint, f"{where}.endpoint")
        m = _ENDPOINT_RE.match(endpoint)
        if not m or not 1 <= int(m.group(2)) <= 65535:
            raise ConfigurationError(f"{where}.endpoint: expected \"host:port\" (port 1-65535), got {_short(endpoint)}")
    if index == 0:
        if term:
            raise ConfigurationError(f"{where}: the first hop is the origin of the flow and cannot terminate TLS")
        if pq == "probe":
            raise ConfigurationError(f"{where}.pq_tls: the origin cannot be probed (it does not listen); "
                                     "use true, false or \"unknown\"")
    if index == last and not term:
        raise ConfigurationError(f"{where}: the last hop is the destination and must have terminates_tls = true "
                                 "(model a cleartext link as pq_tls = false)")
    if pq == "probe" and endpoint is None:
        raise ConfigurationError(f"{where}: pq_tls = \"probe\" needs an endpoint \"host:port\"")
    return Hop(name=name, kind=kind, terminates_tls=term, pq_tls=pq, endpoint=endpoint)


def _flow(raw: Any, where: str) -> Flow:
    if not isinstance(raw, dict):
        raise ConfigurationError(f"{where}: each flow must be a table/object")
    extra = set(raw) - _FLOW_KEYS
    if extra:
        raise ConfigurationError(f"{where}: unknown key(s) {', '.join(sorted(map(str, extra)))}; "
                                 f"allowed: {', '.join(sorted(_FLOW_KEYS))}")
    for key in ("name", "e2e", "hops"):
        if key not in raw:
            raise ConfigurationError(f"{where}: missing required key {key!r}")
    name = _str(raw["name"], f"{where}.name")
    where = f"{where} ({name!r})"
    e2e = raw["e2e"]
    if e2e not in E2E_MODES:
        raise ConfigurationError(f"{where}.e2e: {_short(e2e)} is not one of {', '.join(E2E_MODES)}")
    data_class = _str(raw.get("data_class"), f"{where}.data_class", required=False)
    ret = raw.get("retention_years")
    if ret is not None and (isinstance(ret, bool) or not isinstance(ret, (int, float)) or not 0 <= ret <= 1000):
        raise ConfigurationError(f"{where}.retention_years: expected a number between 0 and 1000, got {_short(ret)}")
    hops = raw["hops"]
    if not isinstance(hops, list) or len(hops) < 2:
        raise ConfigurationError(f"{where}.hops: expected a list of at least 2 hops (origin and destination)")
    parsed = tuple(_hop(h, f"{where}.hops[{i}]", i, len(hops) - 1) for i, h in enumerate(hops))
    names = [h.name for h in parsed]
    if len(set(names)) != len(names):
        raise ConfigurationError(f"{where}.hops: hop names must be unique within a flow")
    return Flow(name=name, e2e=e2e, hops=parsed, data_class=data_class, retention_years=ret)


def parse(data: Any, source: str = "flows") -> FlowsDoc:
    """Validate a decoded flows document. Raises ConfigurationError with a precise location."""
    if not isinstance(data, dict):
        raise ConfigurationError(f"{source}: top level must be a table/object with a 'flows' list")
    extra = set(data) - _TOP_KEYS
    if extra:
        raise ConfigurationError(f"{source}: unknown top-level key(s) {', '.join(sorted(map(str, extra)))}; "
                                 f"allowed: {', '.join(sorted(_TOP_KEYS))}")
    if "version" in data and (isinstance(data["version"], bool) or data["version"] != SCHEMA_VERSION):
        raise ConfigurationError(f"{source}: unsupported version {_short(data['version'])}; expected {SCHEMA_VERSION}")
    title = _str(data.get("title"), f"{source}.title", required=False)
    flows = data.get("flows")
    if not isinstance(flows, list) or not flows:
        raise ConfigurationError(f"{source}: 'flows' must be a non-empty list ([[flows]] in TOML)")
    parsed = tuple(_flow(f, f"{source}: flows[{i}]") for i, f in enumerate(flows))
    seen: set[str] = set()
    for f in parsed:
        if f.name in seen:
            raise ConfigurationError(f"{source}: duplicate flow name {f.name!r}")
        seen.add(f.name)
    return FlowsDoc(flows=parsed, title=title)


def load(path: str | Path) -> FlowsDoc:
    """Read and validate a flows file (.toml or .json; other suffixes are sniffed)."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        reason = getattr(exc, "strerror", None) or "not valid UTF-8"
        raise ConfigurationError(f"cannot read flows file {path}: {reason}") from None
    as_json = path.suffix.lower() == ".json" or (path.suffix.lower() != ".toml" and text.lstrip().startswith("{"))
    try:
        if as_json:
            data = json.loads(text)
        else:
            try:
                import tomllib  # Python 3.11+
            except ModuleNotFoundError:  # pragma: no cover - Python 3.10
                import tomli as tomllib
            data = tomllib.loads(text)
    except ValueError as exc:
        raise ConfigurationError(f"invalid {'JSON' if as_json else 'TOML'} in flows file {path}: {exc}") from None
    return parse(data, str(path))


# ---------------------------------------------------------------------------------------------------
# analysis
# ---------------------------------------------------------------------------------------------------

Prober = Callable[[str], Any]  # returns an object with .ok (bool|None) and .detail (str)


@dataclass
class HopResult:
    hop: Hop
    role: str  # origin | intermediary | pass-through | destination
    pq: bool | None  # effective PQ status of the TLS link INTO this hop (None = unknown / n.a.)
    plaintext_visible: bool
    probe_ok: bool | None = None
    probe_detail: str | None = None


@dataclass
class Link:
    src: str
    dst: str
    via: list[str]
    pq: bool | None


@dataclass
class Finding:
    code: str
    hop: str | None
    message: str


@dataclass
class FlowResult:
    flow: Flow
    status: str
    severity: str
    sensitive: bool
    long_retention: bool
    hops: list[HopResult]
    links: list[Link]
    findings: list[Finding] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)


@dataclass
class Report:
    flows: list[FlowResult]
    title: str | None
    probed: bool
    generated_at: str

    @property
    def counts(self) -> dict[str, int]:
        c = {s: 0 for s in STATUSES}
        for f in self.flows:
            c[f.status] += 1
        return c

    @property
    def exit_code(self) -> int:
        return 2 if any(f.status in FAILING for f in self.flows) else 0


def _and(a: bool | None, b: bool | None) -> bool | None:
    if a is False or b is False:
        return False
    if a is True and b is True:
        return True
    return None


def _bump(sev: str, steps: int) -> str:
    return SEVERITIES[min(SEVERITIES.index(sev) + steps, len(SEVERITIES) - 1)]


def _e2e_hint(flow: Flow) -> str:
    kinds = {h.kind for h in flow.hops}
    if "broker" in kinds:
        return "e2e=session (compact sessions for IoT/MQTT) or e2e=envelope (store-and-forward messages)"
    return "e2e=pqc2 (OHTTP gateway through TLS terminators)"


def analyze_flow(flow: Flow, probe_results: dict[str, Any] | None = None) -> FlowResult:
    probe_results = probe_results or {}
    last = len(flow.hops) - 1
    e2e = flow.e2e != "none"
    hops: list[HopResult] = []
    findings: list[Finding] = []
    recs: list[str] = []

    for i, h in enumerate(flow.hops):
        role = "origin" if i == 0 else "destination" if i == last else ("intermediary" if h.terminates_tls
                                                                          else "pass-through")
        pq: bool | None
        p_ok = p_detail = None
        if h.pq_tls == "probe":
            res = probe_results.get(h.endpoint or "")
            if res is None:
                pq = None
            else:
                p_ok, p_detail = res.ok, str(res.detail)
                pq = p_ok
        elif h.pq_tls == "unknown":
            pq = None
        else:
            pq = bool(h.pq_tls)
        visible = i == 0 or (h.terminates_tls and (not e2e or i == last))
        hops.append(HopResult(hop=h, role=role, pq=pq, plaintext_visible=visible, probe_ok=p_ok, probe_detail=p_detail))

    # TLS links run between consecutive TLS endpoints; pass-through hops are carried along.
    links: list[Link] = []
    start, via = 0, []
    for i in range(1, last + 1):
        hr = hops[i]
        if not hr.hop.terminates_tls:
            via.append(hr.hop.name)
            continue
        pq = _and(hops[0].pq, hr.pq) if start == 0 else hr.pq
        links.append(Link(src=flow.hops[start].name, dst=hr.hop.name, via=via, pq=pq))
        start, via = i, []

    # findings ------------------------------------------------------------------------------------
    intermediaries = [hr for hr in hops if hr.role == "intermediary"]
    for hr in intermediaries:
        if e2e:
            findings.append(Finding("TLS_TERMINATED_CIPHERTEXT_ONLY", hr.hop.name,
                                    f"{hr.hop.name} ({hr.hop.kind}) terminates TLS but only sees pqchannel "
                                    f"ciphertext (e2e={flow.e2e})"))
        else:
            findings.append(Finding("TLS_TERMINATED_AT_INTERMEDIARY", hr.hop.name,
                                    f"{hr.hop.name} ({hr.hop.kind}) terminates TLS and sees the plaintext"))
    for hr in hops:
        if hr.hop.pq_tls == "probe" and hr.probe_ok is None:
            if hr.probe_detail is None:
                findings.append(Finding("NOT_PROBED", hr.hop.name,
                                        f"{hr.hop.name}: pq_tls = \"probe\" but probing was not run (use --probe)"))
            else:
                findings.append(Finding("PROBE_INCONCLUSIVE", hr.hop.name,
                                        f"{hr.hop.name}: probe inconclusive - {hr.probe_detail}"))
    for ln in links:
        label = f"{ln.src} -> {ln.dst}" + (f" (via {', '.join(ln.via)})" if ln.via else "")
        if ln.pq is False:
            if e2e:
                findings.append(Finding("METADATA_ONLY", ln.dst, f"TLS link {label} is classical (no hybrid PQ); "
                                        "only metadata (sizes, timing, endpoints) is exposed to "
                                        "harvest-now-decrypt-later, the payload is protected end to end"))
            else:
                findings.append(Finding("NON_PQ_LINK", ln.dst, f"TLS link {label} does not use hybrid PQ key "
                                        "exchange: recorded traffic is exposed to harvest-now-decrypt-later"))
        elif ln.pq is None and not e2e:
            findings.append(Finding("UNKNOWN_PQ_LINK", ln.dst, f"PQ status of TLS link {label} is unknown"))

    # status --------------------------------------------------------------------------------------
    if e2e:
        status = PROTECTED
    elif intermediaries:
        status = EXPOSED
    elif any(ln.pq is False for ln in links):
        status = HNDL
    elif any(ln.pq is None for ln in links):
        status = UNKNOWN
    else:
        status = TRANSPORT_OK

    # recommendations -----------------------------------------------------------------------------
    if not e2e and intermediaries:
        names = ", ".join(hr.hop.name for hr in intermediaries)
        recs.append(f"Put the pqchannel gateway behind {names} (next to {flow.hops[last].name}) and enable "
                    f"{_e2e_hint(flow)}, so that intermediaries only forward ciphertext.")
    for ln in links:
        if ln.pq is False:
            dst = next(hr for hr in hops if hr.hop.name == ln.dst and hr.hop.terminates_tls)
            fix = []
            if dst.pq is False:
                fix.append(f"enable X25519MLKEM768 on {ln.dst}")
            if ln.src == flow.hops[0].name and hops[0].pq is False:
                fix.append(f"update the TLS stack of {ln.src} to offer X25519MLKEM768 (e.g. OpenSSL 3.5+)")
            what = " and ".join(fix) or f"enable X25519MLKEM768 on {ln.dst}"
            if e2e:
                recs.append(f"Optional (metadata only): {what}.")
            else:
                recs.append(f"{what[0].upper()}{what[1:]} (keep X25519 as fallback).")
    if not e2e:
        unknown = [hr for hr in hops if hr.pq is None and (hr.role != "pass-through")]
        for hr in unknown:
            if hr.hop.pq_tls == "probe" or hr.hop.endpoint:
                recs.append(f"Verify {hr.hop.name}: run `pqchannel exposure scan --probe` or "
                            f"`pqchannel tls-check {hr.hop.endpoint}` (OpenSSL 3.5+).")
            elif hr.role == "origin":
                recs.append(f"Find out whether {hr.hop.name} offers X25519MLKEM768 and set pq_tls explicitly.")
            else:
                recs.append(f"Find out whether {hr.hop.name} negotiates X25519MLKEM768 (add an endpoint and use "
                            "pq_tls = \"probe\", or set it explicitly).")
        if status == HNDL and (flow.retention_years or 0) >= LONG_RETENTION_YEARS:
            recs.append(f"Data is retained {flow.retention_years:g} years: consider {_e2e_hint(flow)} as well, "
                        "so protection does not depend on every TLS hop.")
    if status == TRANSPORT_OK:
        recs.append("No action needed. If a TLS-terminating intermediary is added later, enable e2e.")
    if status == PROTECTED and not recs:
        recs.append("No action needed.")

    # severity ------------------------------------------------------------------------------------
    dc = (flow.data_class or "").strip().lower()
    sensitive = dc in SENSITIVE_CLASSES
    long_ret = flow.retention_years is not None and flow.retention_years >= LONG_RETENTION_YEARS
    severity = BASE_SEVERITY[status]
    if status in (EXPOSED, HNDL, UNKNOWN):
        severity = _bump(severity, int(sensitive) + int(long_ret))

    return FlowResult(flow=flow, status=status, severity=severity, sensitive=sensitive, long_retention=long_ret,
                      hops=hops, links=links, findings=findings, recommendations=list(dict.fromkeys(recs)))


def scan(doc: FlowsDoc, *, probe: bool = False, prober: Prober | None = None,
         now: _dt.datetime | None = None) -> Report:
    """Classify every flow. With probe=True, hops with pq_tls = "probe" are checked once per endpoint
    using ``prober(endpoint)`` (default: :func:`pqchannel.tlscheck.probe`)."""
    results: dict[str, Any] = {}
    if probe:
        if prober is None:
            from .tlscheck import probe as prober  # noqa: PLC0415
        for f in doc.flows:
            for h in f.hops:
                if h.pq_tls == "probe" and h.endpoint and h.endpoint not in results:
                    results[h.endpoint] = prober(h.endpoint)
    now = now or _dt.datetime.now(_dt.timezone.utc)
    return Report(flows=[analyze_flow(f, results) for f in doc.flows], title=doc.title, probed=probe,
                  generated_at=now.replace(microsecond=0).isoformat())


# ---------------------------------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------------------------------

DISCLAIMER = ("Generated by pqchannel exposure (prototype, not externally reviewed). The result reflects only the "
              "inventory in the flows file and, where requested, point-in-time TLS probes; it is not an audit.")


def to_dict(report: Report) -> dict:
    from . import __version__

    return {
        "version": SCHEMA_VERSION,
        "tool": "pqchannel exposure",
        "pqchannel_version": __version__,
        "generated_at": report.generated_at,
        "title": report.title,
        "probed": report.probed,
        "summary": {"flows": len(report.flows), "counts": report.counts, "exit_code": report.exit_code},
        "flows": [{
            "name": fr.flow.name,
            "data_class": fr.flow.data_class,
            "retention_years": fr.flow.retention_years,
            "e2e": fr.flow.e2e,
            "status": fr.status,
            "severity": fr.severity,
            "sensitive": fr.sensitive,
            "long_retention": fr.long_retention,
            "hops": [{
                "name": hr.hop.name,
                "kind": hr.hop.kind,
                "endpoint": hr.hop.endpoint,
                "role": hr.role,
                "terminates_tls": hr.hop.terminates_tls,
                "pq_tls_declared": hr.hop.pq_tls,
                "pq_tls": hr.pq,
                "probe": None if hr.probe_detail is None else {"ok": hr.probe_ok, "detail": hr.probe_detail},
                "plaintext_visible": hr.plaintext_visible,
            } for hr in fr.hops],
            "links": [{"from": ln.src, "to": ln.dst, "via": ln.via, "pq": ln.pq} for ln in fr.links],
            "findings": [{"code": f.code, "hop": f.hop, "message": f.message} for f in fr.findings],
            "recommendations": fr.recommendations,
        } for fr in report.flows],
        "disclaimer": DISCLAIMER,
    }


def render_json(report: Report) -> str:
    return json.dumps(to_dict(report), indent=2, ensure_ascii=False) + "\n"


def _link_label(pq: bool | None) -> str:
    return {True: "==PQ==>", False: "--classical-->", None: "--?-->"}[pq]


def _chain_text(fr: FlowResult) -> str:
    out = []
    for i, hr in enumerate(fr.hops):
        if i > 0:
            if hr.hop.terminates_tls:
                ln = next(ln for ln in fr.links if ln.dst == hr.hop.name)
                out.append(_link_label(ln.pq))
            else:
                out.append("--")
        tag = " [PLAINTEXT]" if hr.plaintext_visible and hr.role != "origin" else ""
        tag = " [pass-through]" if hr.role == "pass-through" else tag
        out.append(f"{hr.hop.name}{tag}")
    return " ".join(out)


def render_text(report: Report) -> str:
    lines = [f"pqchannel exposure map{' - ' + report.title if report.title else ''}",
             f"generated {report.generated_at}  probed: {'yes' if report.probed else 'no'}", ""]
    for fr in report.flows:
        meta = ", ".join(x for x in (fr.flow.data_class,
                                     f"{fr.flow.retention_years:g}y" if fr.flow.retention_years is not None else None,
                                     f"e2e={fr.flow.e2e}") if x)
        lines.append(f"[{fr.status}] ({fr.severity}) {fr.flow.name}  ({meta})")
        lines.append(f"    {_chain_text(fr)}")
        for f in fr.findings:
            lines.append(f"    - {f.message}")
        for r in fr.recommendations:
            lines.append(f"    > {r}")
        lines.append("")
    c = report.counts
    lines.append("summary: " + ", ".join(f"{s}={c[s]}" for s in STATUSES))
    lines.append(DISCLAIMER)
    return "\n".join(lines) + "\n"


_COLOURS = {EXPOSED: "#c62828", HNDL: "#e65100", UNKNOWN: "#757575", TRANSPORT_OK: "#2e7d32", PROTECTED: "#1565c0"}
_CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem;color:#1a1a1a;background:#fafafa}
h1{margin:0 0 .25rem}.meta{color:#555;margin:0 0 1.5rem}
.cards{display:flex;flex-wrap:wrap;gap:.75rem;margin-bottom:1.5rem}
.card{background:#fff;border-radius:8px;padding:.75rem 1rem;border-left:6px solid #999;min-width:9rem;
box-shadow:0 1px 2px rgba(0,0,0,.08)}.card b{display:block;font-size:1.6rem}
table{border-collapse:collapse;width:100%;background:#fff;box-shadow:0 1px 2px rgba(0,0,0,.08)}
th,td{text-align:left;padding:.6rem .75rem;border-bottom:1px solid #e5e5e5;vertical-align:top}
th{background:#f0f0f0;font-size:.85rem;text-transform:uppercase;letter-spacing:.03em}
.badge{display:inline-block;color:#fff;border-radius:4px;padding:.15rem .45rem;font-size:.8rem;font-weight:600}
.chain{display:flex;flex-wrap:wrap;align-items:center;gap:.3rem}
.hop{border:1px solid #bbb;border-radius:6px;padding:.2rem .45rem;background:#fff;font-size:.85rem}
.hop.pt{background:#ffebee;border-color:#c62828}.hop.pass{border-style:dashed;color:#555}
.hop small{display:block;color:#666;font-size:.7rem}
.link{font-size:.75rem;font-weight:600}.link.pq{color:#2e7d32}.link.cl{color:#c62828}.link.unk{color:#757575}
ul{margin:.25rem 0;padding-left:1.1rem}li{margin:.15rem 0}.rec li{color:#0d47a1}
.legend{font-size:.8rem;color:#555;margin:.75rem 0}.disc{font-size:.8rem;color:#666;margin-top:1.5rem}
"""


def render_html(report: Report) -> str:
    e = html.escape
    c = report.counts
    title = "pqchannel exposure map" + (f" - {report.title}" if report.title else "")
    cards = "".join(f'<div class="card" style="border-left-color:{_COLOURS[s]}"><b>{c[s]}</b>{e(s)}</div>'
                    for s in STATUSES)
    rows = []
    for fr in report.flows:
        chain = []
        for i, hr in enumerate(fr.hops):
            if i > 0:
                if hr.hop.terminates_tls:
                    ln = next(ln for ln in fr.links if ln.dst == hr.hop.name)
                    cls, lab = {True: ("pq", "PQ TLS"), False: ("cl", "classical TLS"), None: ("unk", "TLS ?")}[ln.pq]
                    chain.append(f'<span class="link {cls}">&rarr; {lab} &rarr;</span>')
                else:
                    chain.append('<span class="link unk">&rarr;</span>')
            cls = "hop pt" if hr.plaintext_visible and hr.role != "origin" else "hop pass" \
                if hr.role == "pass-through" else "hop"
            note = "plaintext" if hr.plaintext_visible else ("pass-through" if hr.role == "pass-through"
                                                             else "ciphertext only")
            ep = f" &middot; {e(hr.hop.endpoint)}" if hr.hop.endpoint else ""
            chain.append(f'<span class="{cls}">{e(hr.hop.name)}<small>{e(hr.hop.kind)}{ep} &middot; {note}</small></span>')
        meta = [e(fr.flow.data_class)] if fr.flow.data_class else []
        if fr.flow.retention_years is not None:
            meta.append(f"{fr.flow.retention_years:g} years")
        findings = "".join(f"<li>{e(f.message)}</li>" for f in fr.findings) or "<li>none</li>"
        recs = "".join(f"<li>{e(r)}</li>" for r in fr.recommendations)
        rows.append(
            f"<tr><td><b>{e(fr.flow.name)}</b><br><small>{' &middot; '.join(meta) or '&nbsp;'}</small></td>"
            f'<td><span class="badge" style="background:{_COLOURS[fr.status]}">{e(fr.status)}</span>'
            f"<br><small>severity: {e(fr.severity)}</small></td><td>{e(fr.flow.e2e)}</td>"
            f'<td><div class="chain">{"".join(chain)}</div></td>'
            f'<td><ul>{findings}</ul><ul class="rec">{recs}</ul></td></tr>')
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)}</title><style>{_CSS}</style></head><body>
<h1>{e(title)}</h1>
<p class="meta">Generated {e(report.generated_at)} &middot; {len(report.flows)} flows &middot; TLS probing: {"yes" if report.probed else "no"}</p>
<div class="cards">{cards}</div>
<p class="legend">Red hop = plaintext visible there. Arrows show each TLS link: PQ TLS (hybrid X25519MLKEM768),
classical TLS (harvest-now-decrypt-later exposure unless e2e is enabled) or unknown.</p>
<table><thead><tr><th>Flow</th><th>Status</th><th>E2E</th><th>Hop chain</th><th>Findings &amp; recommendations</th></tr></thead>
<tbody>{"".join(rows)}</tbody></table>
<p class="disc">{e(DISCLAIMER)}</p>
</body></html>
"""


def render(report: Report, fmt: str) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "html":
        return render_html(report)
    if fmt == "text":
        return render_text(report)
    raise ConfigurationError(f"unknown format {fmt!r}; expected text, json or html")


def write_template(path: str | Path, force: bool = False) -> Path:
    path = Path(path)
    if path.exists() and not force:
        raise ConfigurationError(f"{path} already exists; use --force to overwrite")
    try:
        path.write_text(TEMPLATE, encoding="utf-8")
    except OSError as exc:
        raise ConfigurationError(f"cannot write {path}: {exc.strerror}") from None
    return path


__all__ = [
    "Hop", "Flow", "FlowsDoc", "Report", "FlowResult", "parse", "load", "scan", "analyze_flow", "render",
    "render_text", "render_json", "render_html", "to_dict", "write_template", "TEMPLATE", "STATUSES",
    "PROTECTED", "EXPOSED", "HNDL", "UNKNOWN", "TRANSPORT_OK", "SCHEMA_VERSION",
]
