"""`pqchannel exposure`: flow classification, validation, probing (mocked), outputs and CLI exit codes."""
import argparse
import json
from pathlib import Path

import pytest

from pqchannel import exposure as ex
from pqchannel.errors import ConfigurationError
from pqchannel.exposure_cli import add_cli
from pqchannel.tlscheck import ProbeResult

ROOT = Path(__file__).resolve().parents[1]


def hop(name, kind="other", term=True, pq=True, endpoint=None):
    h = {"name": name, "kind": kind, "terminates_tls": term, "pq_tls": pq}
    if endpoint:
        h["endpoint"] = endpoint
    return h


def client(pq=True):
    return hop("client", "client", term=False, pq=pq)


def flow(hops, e2e="none", **kw):
    return {"name": kw.pop("name", "f"), "e2e": e2e, "hops": hops, **kw}


def analyze(f, **kw):
    return ex.scan(ex.parse({"flows": [f]}), **kw).flows[0]


def run_cli(argv):
    p = argparse.ArgumentParser(prog="pqchannel")
    sub = p.add_subparsers(dest="cmd", required=True)
    add_cli(sub)
    a = p.parse_args(argv)
    with pytest.raises(SystemExit) as e:
        a.func(a)
        raise SystemExit(0)
    return e.value.code


# --- classification ------------------------------------------------------------------------------

def test_transport_ok():
    r = analyze(flow([client(), hop("lb", "lb", term=False, pq="unknown"), hop("api", "backend")]))
    assert r.status == ex.TRANSPORT_OK and r.severity == "info"
    assert [ln.via for ln in r.links] == [["lb"]]


def test_exposed_at_intermediary():
    r = analyze(flow([client(), hop("cdn", "cdn"), hop("api", "backend")]))
    assert r.status == ex.EXPOSED
    assert any(f.code == "TLS_TERMINATED_AT_INTERMEDIARY" and f.hop == "cdn" for f in r.findings)
    assert any("pqchannel gateway behind cdn" in x and "e2e=pqc2" in x for x in r.recommendations)
    assert [h.plaintext_visible for h in r.hops] == [True, True, True]


def test_broker_recommends_session():
    r = analyze(flow([client(), hop("mqtt", "broker"), hop("ingest", "backend")]))
    assert any("e2e=session" in x for x in r.recommendations)


def test_hndl_risk_and_recommendation():
    r = analyze(flow([client(), hop("api", "backend", pq=False)]))
    assert r.status == ex.HNDL and r.severity == "medium"
    assert any("Enable X25519MLKEM768 on api" in x for x in r.recommendations)


def test_hndl_from_classical_origin():
    r = analyze(flow([client(pq=False), hop("api", "backend", pq=True)]))
    assert r.status == ex.HNDL
    assert any("TLS stack of client" in x for x in r.recommendations)


def test_unknown():
    r = analyze(flow([client(pq="unknown"), hop("api", "backend")]))
    assert r.status == ex.UNKNOWN and r.severity == "low"


def test_protected_with_metadata_note():
    r = analyze(flow([client(pq=False), hop("cdn", "cdn", pq=False), hop("api", "backend")], e2e="pqc2"))
    assert r.status == ex.PROTECTED and r.severity == "info"
    codes = {f.code for f in r.findings}
    assert "METADATA_ONLY" in codes and "TLS_TERMINATED_CIPHERTEXT_ONLY" in codes
    assert [h.plaintext_visible for h in r.hops] == [True, False, True]


def test_exposed_takes_precedence_over_hndl():
    r = analyze(flow([client(), hop("waf", "waf", pq=False), hop("api", "backend", pq=False)]))
    assert r.status == ex.EXPOSED
    assert sum(f.code == "NON_PQ_LINK" for f in r.findings) == 2


@pytest.mark.parametrize("extra, sev", [
    ({}, "medium"),
    ({"data_class": "Health"}, "high"),
    ({"retention_years": 10}, "high"),
    ({"data_class": "financial", "retention_years": 30}, "critical"),
    ({"data_class": "public", "retention_years": 1}, "medium"),
])
def test_severity_bump(extra, sev):
    assert analyze(flow([client(), hop("api", pq=False)], **extra)).severity == sev


# --- probing ------------------------------------------------------------------------------------

def probe_flow():
    return flow([client(), hop("edge", "lb", pq="probe", endpoint="edge.example:443"),
                 hop("api", "backend", pq="probe", endpoint="api.example:8443")])


def test_probe_not_run_is_unknown():
    r = analyze(probe_flow())
    assert r.status == ex.EXPOSED  # edge terminates TLS
    assert sum(f.code == "NOT_PROBED" for f in r.findings) == 2
    assert all(ln.pq is None for ln in r.links)


def test_probe_injected_results_and_caching():
    calls = []
    answers = {"edge.example:443": ProbeResult(True, "ok"), "api.example:8443": ProbeResult(False, "not pq")}

    def prober(ep):
        calls.append(ep)
        return answers[ep]

    doc = ex.parse({"flows": [probe_flow(), {**probe_flow(), "name": "g"}]})
    rep = ex.scan(doc, probe=True, prober=prober)
    assert sorted(calls) == sorted(answers)  # each endpoint probed once
    r = rep.flows[0]
    assert [ln.pq for ln in r.links] == [True, False]
    assert r.hops[2].probe_detail == "not pq"


def test_probe_inconclusive():
    r = analyze(flow([client(), hop("api", pq="probe", endpoint="api.example:443")]),
                probe=True, prober=lambda ep: ProbeResult(None, "OpenSSL 3.0 is too old"))
    assert r.status == ex.UNKNOWN
    assert any(f.code == "PROBE_INCONCLUSIVE" and "too old" in f.message for f in r.findings)


def test_default_prober_uses_tlscheck(monkeypatch):
    import pqchannel.tlscheck as tc
    monkeypatch.setattr(tc, "probe", lambda ep: ProbeResult(True, "fake"))
    r = analyze(flow([client(), hop("api", pq="probe", endpoint="api.example:443")]), probe=True)
    assert r.status == ex.TRANSPORT_OK


def test_tlscheck_probe_with_fake_openssl(tmp_path):
    from test_tlscheck import fake_openssl
    from pqchannel.tlscheck import probe
    assert probe("example.com:443", fake_openssl(tmp_path, "3.5.1", True)).ok is True
    assert probe("example.com", fake_openssl(tmp_path, "3.5.1", False)).ok is False
    old = probe("example.com", fake_openssl(tmp_path, "3.0.13", True))
    assert old.ok is None and "too old" in old.detail
    assert probe("x:1", str(tmp_path / "missing-openssl")).ok is None
    assert probe("-oops:1").ok is None


def test_tlscheck_check_unchanged(tmp_path, capsys):
    from test_tlscheck import fake_openssl
    from pqchannel.tlscheck import check
    assert check("example.com:443", fake_openssl(tmp_path, "3.5.1", True)) is True
    assert capsys.readouterr().out.startswith("example.com:443: OK - negotiated")
    assert check("example.com", fake_openssl(tmp_path, "3.0.13", True)) is False
    assert "too old" in capsys.readouterr().out


# --- validation ---------------------------------------------------------------------------------

@pytest.mark.parametrize("data, needle", [
    ([], "top level"),
    ({"flows": []}, "non-empty list"),
    ({"flows": [], "extra": 1}, "unknown top-level"),
    ({"version": 2, "flows": [flow([client(), hop("a")])]}, "unsupported version"),
    ({"flows": [flow([client(), hop("a")], e2e="tls")]}, "e2e"),
    ({"flows": [flow([hop("a")])]}, "at least 2 hops"),
    ({"flows": [{"name": "x", "hops": [client(), hop("a")]}]}, "missing required key 'e2e'"),
    ({"flows": [flow([client(), hop("a", kind="router")])]}, "kind"),
    ({"flows": [flow([client(), hop("a", term="yes")])]}, "terminates_tls"),
    ({"flows": [flow([client(), hop("a", pq="maybe")])]}, "pq_tls"),
    ({"flows": [flow([client(), hop("a", pq="probe")])]}, "needs an endpoint"),
    ({"flows": [flow([client(), hop("a", endpoint="a.example")])]}, "host:port"),
    ({"flows": [flow([client(), hop("a", endpoint="a.example:70000")])]}, "host:port"),
    ({"flows": [flow([client(), hop("a", endpoint="-oProxy:443")])]}, "host:port"),
    ({"flows": [flow([hop("c", term=True), hop("a")])]}, "origin"),
    ({"flows": [flow([client(pq="probe"), hop("a")])]}, "origin cannot be probed"),
    ({"flows": [flow([client(), hop("a", term=False)])]}, "destination"),
    ({"flows": [flow([client(), hop("a"), hop("a")])]}, "unique"),
    ({"flows": [flow([client(), {**hop("a"), "colour": 1}])]}, "unknown key"),
    ({"flows": [flow([client(), hop("a")], retention_years=True)]}, "retention_years"),
    ({"flows": [flow([client(), hop("a")], retention_years=-1)]}, "retention_years"),
    ({"flows": [flow([client(), hop("a")]), flow([client(), hop("a")])]}, "duplicate flow name"),
])
def test_validation_errors(data, needle):
    with pytest.raises(ConfigurationError, match=None) as e:
        ex.parse(data)
    assert needle in str(e.value)


def test_load_bad_files(tmp_path):
    with pytest.raises(ConfigurationError, match="cannot read"):
        ex.load(tmp_path / "nope.toml")
    (tmp_path / "bad.toml").write_text("flows = [", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="invalid TOML"):
        ex.load(tmp_path / "bad.toml")
    (tmp_path / "bad.json").write_text("{", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="invalid JSON"):
        ex.load(tmp_path / "bad.json")


def test_json_input(tmp_path):
    p = tmp_path / "f.json"
    p.write_text(json.dumps({"flows": [flow([client(), hop("api")])]}), encoding="utf-8")
    assert ex.scan(ex.load(p)).flows[0].status == ex.TRANSPORT_OK


# --- template / example ---------------------------------------------------------------------------

def test_example_file_matches_template():
    assert (ROOT / "examples" / "flows.example.toml").read_text(encoding="utf-8") == ex.TEMPLATE


def test_template_parses_and_covers_statuses():
    rep = ex.scan(ex.load(ROOT / "examples" / "flows.example.toml"))
    assert len(rep.flows) == 4
    assert {f.status for f in rep.flows} >= {ex.EXPOSED, ex.PROTECTED, ex.TRANSPORT_OK}


def test_init_refuses_overwrite(tmp_path, capsys):
    p = tmp_path / "flows.toml"
    assert run_cli(["exposure", "init", str(p)]) == 0
    assert p.read_text(encoding="utf-8") == ex.TEMPLATE
    p.write_text("mine", encoding="utf-8")
    assert run_cli(["exposure", "init", str(p)]) == 1
    assert "already exists" in capsys.readouterr().err and p.read_text() == "mine"
    assert run_cli(["exposure", "init", str(p), "--force"]) == 0
    assert p.read_text(encoding="utf-8") == ex.TEMPLATE


# --- outputs & exit codes -------------------------------------------------------------------------

def write(tmp_path, *flows, title=None):
    data = {"flows": list(flows)}
    if title:
        data["title"] = title
    p = tmp_path / "flows.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


def test_exit_codes(tmp_path, capsys):
    ok = write(tmp_path, flow([client(), hop("api")]), flow([client(), hop("cdn"), hop("api")], e2e="session",
                                                             name="g"))
    assert run_cli(["exposure", "scan", str(ok)]) == 0
    bad = write(tmp_path, flow([client(), hop("api", pq=False)]))
    assert run_cli(["exposure", "scan", str(bad)]) == 2
    unk = write(tmp_path, flow([client(pq="unknown"), hop("api")]))
    assert run_cli(["exposure", "scan", str(unk)]) == 0
    assert run_cli(["exposure", "scan", str(tmp_path / "missing.toml")]) == 1
    (tmp_path / "x.json").write_text('{"flows": [{"name": 1}]}', encoding="utf-8")
    assert run_cli(["exposure", "scan", str(tmp_path / "x.json")]) == 1
    assert "error:" in capsys.readouterr().err


def test_json_output_schema(tmp_path, capsys):
    p = write(tmp_path, flow([client(), hop("cdn", "cdn"), hop("api", "backend", pq=False)], data_class="pii"))
    out = tmp_path / "r.json"
    assert run_cli(["exposure", "scan", str(p), "--format", "json", "--out", str(out)]) == 2
    d = json.loads(out.read_text(encoding="utf-8"))
    assert d["version"] == 1 and d["summary"]["counts"][ex.EXPOSED] == 1 and d["summary"]["exit_code"] == 2
    f = d["flows"][0]
    assert f["status"] == ex.EXPOSED and f["severity"] == "critical"
    assert [h["plaintext_visible"] for h in f["hops"]] == [True, True, True]
    assert [ln["pq"] for ln in f["links"]] == [True, False]
    assert set(f) >= {"name", "data_class", "retention_years", "e2e", "hops", "links", "findings", "recommendations"}
    assert "wrote json report" in capsys.readouterr().out


def test_html_escapes_user_strings(tmp_path):
    evil = "<script>alert(1)</script>"
    p = write(tmp_path, flow([hop(evil, "client", term=False), hop("cdn&co", "cdn"), hop("api", "backend")],
                             name=evil, data_class=evil), title=evil)
    out = tmp_path / "r.html"
    assert run_cli(["exposure", "scan", str(p), "--format", "html", "--out", str(out)]) == 2
    page = out.read_text(encoding="utf-8")
    assert "<script" not in page.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page and "cdn&amp;co" in page
    assert page.startswith("<!DOCTYPE html>") and "not externally reviewed" in page
    assert "http://" not in page and "https://" not in page and "<link" not in page  # self-contained
    assert ex.EXPOSED in page


def test_text_output(tmp_path, capsys):
    p = write(tmp_path, flow([client(), hop("lb", "lb", term=False, pq="unknown"), hop("api", "backend")]))
    assert run_cli(["exposure", "scan", str(p)]) == 0
    out = capsys.readouterr().out
    assert "[TRANSPORT_OK]" in out and "==PQ==>" in out and "lb [pass-through]" in out


def test_cli_probe_flag_uses_openssl_option(tmp_path, capsys):
    from test_tlscheck import fake_openssl
    p = write(tmp_path, flow([client(), hop("api", pq="probe", endpoint="api.example:443")]))
    fake = fake_openssl(tmp_path, "3.5.1", False)
    assert run_cli(["exposure", "scan", str(p), "--probe", "--openssl", fake, "--format", "json"]) == 2
    d = json.loads(capsys.readouterr().out)
    assert d["probed"] is True and d["flows"][0]["hops"][1]["probe"]["ok"] is False
