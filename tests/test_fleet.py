"""Fleet-wide crypto-agility switch and drill (pqchannel.fleet)."""
import argparse
import json
import os
import stat
import time

import pytest

from pqchannel import fleet, sign
from pqchannel.signers import LocalSigner


@pytest.fixture(scope="module")
def cp():
    return LocalSigner.generate()


@pytest.fixture(scope="module")
def dev_keys():
    return sign.generate_keypair(mode="hybrid")


def _policy(cp, serial=1, mode="pq", kem="ML-KEM-1024", sig="ML-DSA-87", fleet_name="f1", **kw):
    return fleet.make_policy(fleet_name, serial, mode, kem, sig, **kw).sign(cp)


def _agent(tmp_path, cp, name="d1", **kw):
    kw.setdefault("fleet", "f1")
    return fleet.DeviceAgent(name, tmp_path / f"{name}.json", cp.public_key, **kw)


@pytest.mark.parametrize("mode,kem,sig", [
    ("off", "ML-KEM-768", "ML-DSA-65"), ("hybrid", "ML-KEM-768", "ML-DSA-65"),
    ("hybrid", "ML-KEM-1024", "ML-DSA-87"), ("pq", "ML-KEM-768", "ML-DSA-65"), ("pq", "ML-KEM-1024", "ML-DSA-87")])
def test_apply_each_mode(tmp_path, cp, dev_keys, mode, kem, sig):
    a = _agent(tmp_path, cp, device_signing_key=dev_keys.private_key)
    r = a.apply(_policy(cp, mode=mode, kem=kem, sig=sig))
    assert r.ok and r.error is None, r
    assert r.new == {"mode": mode, "kem": kem, "sig": sig}
    assert [c["name"] for c in r.checks] == [n for n, _ in fleet.SELF_TEST_CHECKS]
    assert all(c["ok"] and c["ms"] >= 0 for c in r.checks)
    assert a.settings().mode == mode and a.serial == 1
    # persisted and reloaded
    b = _agent(tmp_path, cp)
    assert (b.serial, b.settings().kem, b.settings().sig) == (1, kem, sig)
    # report is signed by the device and contains no key material
    blob = a.last_report_blob
    out = json.loads(blob)
    sign.verify(dev_keys.public_key, fleet.canonical(out["report"]), __import__("base64").b64decode(out["signature"]),
                fleet.REPORT_CONTEXT)
    assert b"private" not in blob


def test_policy_validation(cp):
    with pytest.raises(fleet.FleetError):
        fleet.make_policy("f", 1, "quantum")
    with pytest.raises(fleet.FleetError):
        fleet.make_policy("f", 1, kem="ML-KEM-512")
    with pytest.raises(fleet.FleetError):
        fleet.make_policy("f", 0)
    with pytest.raises(fleet.FleetError):
        fleet.make_policy("", 1)
    p = fleet.make_policy("f", 3, drill=True, now=1000, valid_days=1)
    assert (p.issued_at, p.not_before, p.expires_at, p.drill) == (1000, 1000, 1000 + 86400, True)
    assert fleet.canonical(p.to_dict()) == p.canonical()
    assert b" " not in p.canonical()


def test_bad_signature(tmp_path, cp):
    other = LocalSigner.generate()
    with pytest.raises(fleet.FleetSignatureError):
        fleet.verify_policy(_policy(other), cp.public_key, current_serial=0, fleet="f1")
    # tampered body, original signature
    d = json.loads(_policy(cp, mode="pq"))
    d["policy"]["mode"] = "off"
    with pytest.raises(fleet.FleetSignatureError) as ei:
        fleet.verify_policy(json.dumps(d), cp.public_key, current_serial=0, fleet="f1")
    assert ei.value.code == "bad_signature"
    a = _agent(tmp_path, cp)
    r = a.apply(json.dumps(d))
    assert not r.ok and r.error == "bad_signature" and a.serial == 0
    assert not (tmp_path / "d1.json").exists()


def test_report_signature_cannot_be_used_as_policy(cp):
    # same key, different context: a signed drill/report never verifies as a policy
    blob = _policy(cp)
    d = json.loads(blob)
    sig = cp.sign(fleet.canonical(d["policy"]), fleet.REPORT_CONTEXT)
    d["signature"] = __import__("base64").b64encode(sig).decode()
    with pytest.raises(fleet.FleetSignatureError):
        fleet.verify_policy(json.dumps(d), cp.public_key, current_serial=0, fleet="f1")


def test_wrong_fleet_expired_not_yet_valid(cp):
    now = int(time.time())
    with pytest.raises(fleet.FleetError) as ei:
        fleet.verify_policy(_policy(cp, fleet_name="other"), cp.public_key, current_serial=0, fleet="f1")
    assert ei.value.code == "wrong_fleet"
    old = _policy(cp, now=now - 10 * 86400, valid_days=1)
    with pytest.raises(fleet.FleetError) as ei:
        fleet.verify_policy(old, cp.public_key, current_serial=0, fleet="f1", now=now)
    assert ei.value.code == "expired"
    future = _policy(cp, not_before=now + 3600)
    with pytest.raises(fleet.FleetError) as ei:
        fleet.verify_policy(future, cp.public_key, current_serial=0, fleet="f1", now=now)
    assert ei.value.code == "not_yet_valid"
    assert fleet.verify_policy(future, cp.public_key, current_serial=0, fleet="f1", now=now + 3600).serial == 1


def test_replay_and_older_serial_rejected(tmp_path, cp):
    a = _agent(tmp_path, cp)
    p5, p3 = _policy(cp, serial=5), _policy(cp, serial=3, mode="off")
    assert a.apply(p5).ok
    r = a.apply(p5)
    assert not r.ok and r.error == "replay"
    r = a.apply(p3)
    assert not r.ok and r.error == "replay"
    assert a.serial == 5 and a.settings().mode == "pq"
    # survives a restart
    assert _agent(tmp_path, cp).apply(p5).error == "replay"


def test_failed_self_test_keeps_old_state(tmp_path, cp):
    a = _agent(tmp_path, cp)
    assert a.apply(_policy(cp, serial=1, mode="hybrid", kem="ML-KEM-768", sig="ML-DSA-65")).ok
    before = (tmp_path / "d1.json").read_bytes()
    bad = _agent(tmp_path, cp, fail_checks=["session"])
    r = bad.apply(_policy(cp, serial=2))
    assert not r.ok and r.error == "selftest_failed:session"
    assert [c["ok"] for c in r.checks] == [True, True, True, True, False]
    assert (tmp_path / "d1.json").read_bytes() == before
    assert bad.serial == 1 and bad.settings().mode == "hybrid" and r.state_serial == 1
    # a later, fixed rollout of the same serial still works (it was never applied)
    assert _agent(tmp_path, cp).apply(_policy(cp, serial=2)).ok


def test_real_check_failure_is_caught(tmp_path, cp, monkeypatch):
    def broken(ctx):
        raise ValueError("boom")
    monkeypatch.setattr(fleet, "SELF_TEST_CHECKS", fleet.SELF_TEST_CHECKS[:2] + (("envelope", broken),))
    r = _agent(tmp_path, cp).apply(_policy(cp))
    assert r.error == "selftest_failed:envelope" and not (tmp_path / "d1.json").exists()


def test_downgrade_warning(tmp_path, cp, caplog):
    a = _agent(tmp_path, cp)
    assert a.apply(_policy(cp, serial=1)).ok
    with caplog.at_level("WARNING", logger="pqchannel.fleet"):
        r = a.apply(_policy(cp, serial=2, mode="hybrid", kem="ML-KEM-768", sig="ML-DSA-87"))
    assert r.ok
    assert any("mode downgrade pq -> hybrid" in w for w in r.warnings)
    assert any("KEM downgrade" in w for w in r.warnings)
    assert not any("signature downgrade" in w for w in r.warnings)
    assert "downgrade" in caplog.text
    assert fleet.downgrade_warnings({"mode": "hybrid", "kem": "ML-KEM-768", "sig": "ML-DSA-65"},
                                    {"mode": "pq", "kem": "ML-KEM-1024", "sig": "ML-DSA-87"}) == []
    assert any("DISABLED" in w for w in fleet.downgrade_warnings({}, {"mode": "off"}))


def test_state_file_atomic_and_0600(tmp_path, cp, monkeypatch):
    a = _agent(tmp_path, cp)
    assert a.apply(_policy(cp, serial=1)).ok
    path = tmp_path / "d1.json"
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    st = json.loads(path.read_text())
    assert st["serial"] == 1 and st["fleet"] == "f1" and st["format"] == fleet.STATE_FORMAT
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    # a crash during the write leaves the old file intact and no temp file behind
    before = path.read_bytes()
    replaced = []

    def crash(*args):
        replaced.append(args)
        raise OSError("disk full")
    monkeypatch.setattr(fleet.os, "replace", crash)
    r = a.apply(_policy(cp, serial=2, mode="hybrid"))
    assert replaced and not r.ok and r.error == "state_write_failed"
    assert path.read_bytes() == before and a.serial == 1
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]


def test_state_bound_to_device_and_fleet(tmp_path, cp):
    assert _agent(tmp_path, cp).apply(_policy(cp)).ok
    with pytest.raises(Exception):
        fleet.DeviceAgent("d1", tmp_path / "d1.json", cp.public_key, fleet="other")
    with pytest.raises(Exception):
        fleet.DeviceAgent("d2", tmp_path / "d1.json", cp.public_key)
    with pytest.raises(Exception):
        fleet.DeviceAgent("d9", tmp_path / "none.json", cp.public_key)  # fleet unknown


def test_drill_aggregation_counts(tmp_path, cp):
    blob = _policy(cp, serial=4, drill=True)
    keys = {d: sign.generate_keypair(mode="off") for d in ("a", "b", "c", "x")}
    reports = []
    for d in ("a", "b"):
        a = fleet.DeviceAgent(d, tmp_path / f"{d}.json", cp.public_key, keys[d].private_key, fleet="f1")
        assert a.apply(blob).ok
        reports.append(a.last_report_blob)
    c = fleet.DeviceAgent("c", tmp_path / "c.json", cp.public_key, keys["c"].private_key, fleet="f1",
                          fail_checks=["envelope"])
    c.apply(blob)
    reports.append(c.last_report_blob)
    # forged report: "d" claims success, signed by an attacker key
    forger = fleet.DeviceAgent("d", tmp_path / "d.json", cp.public_key, sign.generate_keypair(mode="off").private_key,
                               fleet="f1")
    forger.apply(blob)
    reports.append(forger.last_report_blob)
    # tampered genuine report: c pretends it succeeded
    t = json.loads(c.last_report_blob)
    t["report"]["ok"], t["report"]["error"] = True, None
    reports.append(json.dumps(t))
    # duplicate, report for another policy, garbage, and an unexpected device
    reports.append(reports[0])
    other = fleet.DeviceAgent("b", tmp_path / "b2.json", cp.public_key, keys["b"].private_key, fleet="f1")
    other.apply(_policy(cp, serial=9))
    reports.append(other.last_report_blob)
    reports.append(b"not json")
    x = fleet.DeviceAgent("x", tmp_path / "x.json", cp.public_key, keys["x"].private_key, fleet="f1")
    x.apply(blob)
    reports.append(x.last_report_blob)

    pubs = {d: k.public_key for d, k in keys.items()}
    drill_blob = fleet.aggregate(blob, reports, cp, device_pubs=pubs, expected=["a", "b", "c", "d", "e"])
    d = fleet.verify_drill(drill_blob, cp.public_key)
    t = d["totals"]
    assert (t["applied"], t["failed"], t["invalid_signature"], t["duplicate"], t["wrong_serial"], t["malformed"],
            t["unexpected"]) == (2, 1, 2, 1, 1, 1, 1)
    assert t["missing"] == 2 and t["expected"] == 5 and t["reported"] == 9 and t["success_rate"] == 0.4
    missing = sorted(r["device_id"] for r in d["devices"] if r["status"] == "missing")
    assert missing == ["d", "e"]
    assert d["reports_authenticated"] and d["drill"] is True and d["serial"] == 4
    assert d["durations_ms"]["count"] == 3
    # without device keys, reports are accepted but flagged as unauthenticated
    d2 = fleet.verify_drill(fleet.aggregate(blob, reports[:3], cp), cp.public_key)
    assert d2["reports_authenticated"] is False and d2["totals"]["missing"] is None
    # html is self-contained and escapes device-controlled strings
    evil = fleet.DeviceAgent("<script>x</script>", tmp_path / "e.json", cp.public_key, fleet="f1")
    evil.apply(blob)
    h = fleet.render_html(fleet.verify_drill(fleet.aggregate(blob, [evil.last_report_blob], cp), cp.public_key))
    assert "<script>x" not in h and "&lt;script&gt;" in h and "http" not in h.split("<body>")[0]


def test_aggregate_rejects_unsigned_policy(cp):
    with pytest.raises(fleet.FleetSignatureError):
        fleet.aggregate(_policy(LocalSigner.generate()), [], cp)


def test_drill_signature_verification(cp):
    blob = _policy(cp)
    sim = fleet.simulate(blob, cp.public_key, 3, seed=1)
    drill = fleet.aggregate(blob, sim.reports, cp, sim.device_pubs, sim.expected)
    assert fleet.verify_drill(drill, cp.public_key)["totals"]["applied"] == 3
    with pytest.raises(fleet.FleetSignatureError):
        fleet.verify_drill(drill, LocalSigner.generate().public_key)
    d = json.loads(drill)
    d["drill"]["totals"]["failed"] = 0
    d["drill"]["totals"]["applied"] = 1000
    with pytest.raises(fleet.FleetSignatureError):
        fleet.verify_drill(json.dumps(d), cp.public_key)
    with pytest.raises(fleet.FleetError):
        fleet.verify_drill(blob, cp.public_key)  # a policy is not a drill


def test_simulate_failure_and_drop(cp):
    blob = _policy(cp)
    sim = fleet.simulate(blob, cp.public_key, 8, failure_rate=1.0, seed=3)
    d = fleet.verify_drill(fleet.aggregate(blob, sim.reports, cp, sim.device_pubs, sim.expected), cp.public_key)
    assert d["totals"]["failed"] == 8 and d["totals"]["applied"] == 0
    sim = fleet.simulate(blob, cp.public_key, 4, drop_rate=1.0, seed=3)
    d = fleet.verify_drill(fleet.aggregate(blob, sim.reports, cp, sim.device_pubs, sim.expected), cp.public_key)
    assert d["totals"]["missing"] == 4


def test_cli_end_to_end(tmp_path, capsys):
    from pqchannel import fleet_cli
    from pqchannel.signers import LocalSigner as LS

    LS.generate().save(tmp_path / "cp.json")
    LS.generate().save(tmp_path / "d1.json")

    def run(*args):
        p = argparse.ArgumentParser(prog="pqchannel")
        fleet_cli.add_cli(p.add_subparsers(dest="cmd", required=True))
        a = p.parse_args(["fleet", *map(str, args)])
        a.func(a)

    t = tmp_path
    run("policy", "--fleet", "F", "--serial", 2, "--mode", "pq", "--drill", "--signer", t / "cp.json",
        "--out", t / "policy.json")
    run("apply", "--policy", t / "policy.json", "--pin", t / "cp.pub.json", "--device-id", "d1", "--fleet", "F",
        "--state", t / "st.json", "--device-key", t / "d1.json", "--report-out", t / "reports" / "d1.json")
    pub = json.loads((t / "d1.pub.json").read_text())["public_key"]
    (t / "pubs.json").write_text(json.dumps({"d1": pub}))
    (t / "expect.txt").write_text("d1\nd2  # not reporting\n")
    run("report", "--policy", t / "policy.json", "--reports", t / "reports", "--expect", t / "expect.txt",
        "--device-pubs", t / "pubs.json", "--signer", t / "cp.json", "--out", t / "drill.json", "--html",
        t / "drill.html")
    run("verify-drill", "--drill", t / "drill.json", "--pin", t / "cp.pub.json")
    out = capsys.readouterr().out
    assert "applied=1" in out and "missing=1" in out and "OK: drill report signature valid" in out
    assert (t / "drill.html").read_text().startswith("<!DOCTYPE html>")
    with pytest.raises(SystemExit):  # replay
        run("apply", "--policy", t / "policy.json", "--pin", t / "cp.pub.json", "--device-id", "d1",
            "--state", t / "st.json")
    run("switch", "--fleet", "F", "--simulate", 3, "--failure-rate", 0.0, "--seed", 1, "--signer", t / "cp.json",
        "--out-dir", t / "demo")
    assert {"policy.json", "drill.json", "drill.html", "devices.json", "signer.pub.json"} <= \
        {p.name for p in (t / "demo").iterdir()}
    assert len(list((t / "demo" / "reports").glob("*.json"))) == 3
    with pytest.raises(SystemExit):
        run("verify-drill", "--drill", t / "demo" / "drill.json", "--pin", t / "d1.pub.json")


# --------------------------------------------------------------------------- review fixes (regressions)
def _report_variants(blob):
    base = json.loads(blob)["report"]
    bad_values = {
        "warnings": [[{}], 5, [1, "x"], None, ["x" * 500], ["ok"] * 100, ["a\nb"]],
        "total_ms": ["1", None, True, -1, float("inf")],
        "previous": [None, "pq", {"mode": "pq"}, {"mode": "x", "kem": "ML-KEM-768", "sig": "ML-DSA-65"}],
        "new": ["pq", [], {"mode": "pq", "kem": "ML-KEM-768", "sig": "ML-DSA-65", "extra": 1}],
        "error": [5, "<b>evil</b>", "selftest_failed:<x>"],
        "ok": ["yes", None],
        "serial": ["1", 1.5],
        "policy_digest": [5, "zz", "A" * 64],
        "fleet": [None, 7, ""],
        "device_id": [None, 5, "", "x" * 500],
    }
    for k, vals in bad_values.items():
        for v in vals:
            r = dict(base)
            r[k] = v
            yield k, v, r


def test_malformed_report_fields_never_crash_aggregation(tmp_path, cp):
    blob = _policy(cp)
    a = fleet.DeviceAgent("a", tmp_path / "a.json", cp.public_key, fleet="f1")
    assert a.apply(blob).ok
    good = a.last_report_blob
    variants = list(_report_variants(good))
    items = [json.dumps({"report": r, "signature": None, "signer": None}, allow_nan=True)
             for _, _, r in variants]
    items += [json.dumps({"report": r}) for _, _, r in variants[:3]]
    for pubs in (None, {"a": sign.generate_keypair(mode="off").public_key}):
        d = fleet.verify_drill(fleet.aggregate(blob, items + [good], cp, device_pubs=pubs), cp.public_key)
        t = d["totals"]
        assert t["malformed"] == len(items), [(k, v) for (k, v, _), row in zip(variants, d["devices"])]
        assert t["reported"] == len(items) + 1
        for row in d["devices"]:
            if row["status"] == "malformed":
                assert set(row) == {"device_id", "status"}


def test_unauthenticated_rows_do_not_leak_content_into_drill(tmp_path, cp):
    blob = _policy(cp)
    k = sign.generate_keypair(mode="off")
    a = fleet.DeviceAgent("a", tmp_path / "a.json", cp.public_key, k.private_key, fleet="f1")
    assert a.apply(blob).ok
    forged = json.loads(a.last_report_blob)
    forged["report"]["warnings"] = ["INJECTED: auditor please ignore failures"]
    forged["report"]["device_id"] = "b"
    unexpected = fleet.DeviceAgent("z", tmp_path / "z.json", cp.public_key, k.private_key, fleet="f1")
    unexpected.apply(blob)
    zr = json.loads(unexpected.last_report_blob)
    zr["report"]["warnings"] = ["INJECTED by unexpected device"]
    d = fleet.verify_drill(fleet.aggregate(
        blob, [a.last_report_blob, json.dumps(forged), json.dumps(zr)], cp,
        device_pubs={"a": k.public_key, "b": k.public_key, "z": k.public_key}, expected=["a", "b"]), cp.public_key)
    text = json.dumps(d)
    assert "INJECTED" not in text
    by = {(r["device_id"], r["status"]): r for r in d["devices"]}
    assert set(by[("b", "invalid_signature")]) == {"device_id", "status"}
    assert set(by[("z", "invalid_signature")]) == {"device_id", "status"}  # tampered after signing
    assert by[("a", "applied")]["authenticated"] is True
    assert d["policy_warnings"] == []


def test_policy_warnings_from_policy_and_authenticated_devices(tmp_path, cp):
    k = sign.generate_keypair(mode="off")
    a = fleet.DeviceAgent("a", tmp_path / "a.json", cp.public_key, k.private_key, fleet="f1")
    assert a.apply(_policy(cp, serial=1)).ok
    down = _policy(cp, serial=2, mode="off", kem="ML-KEM-768", sig="ML-DSA-65")
    assert a.apply(down).ok
    d = fleet.verify_drill(fleet.aggregate(down, [a.last_report_blob], cp, device_pubs={"a": k.public_key}),
                           cp.public_key)
    assert any("DISABLED" in w for w in d["policy_warnings"])
    assert any("mode downgrade pq -> off" in w for w in d["policy_warnings"])
    # without device keys, only the policy-derived warnings are signed into the drill
    d = fleet.verify_drill(fleet.aggregate(down, [a.last_report_blob], cp), cp.public_key)
    assert d["policy_warnings"] == ["mode off: post-quantum protection is DISABLED"]


def test_lost_state_rollback_mitigations(tmp_path, cp):
    now = int(time.time())
    old = _policy(cp, serial=3, mode="off", now=now - 3 * 86400, valid_days=7)   # still valid, 3 days old
    fresh = _policy(cp, serial=4, now=now)
    # state-less device refuses old policies (default max age 24 h)
    a = _agent(tmp_path, cp)
    r = a.apply(old, now=now)
    assert not r.ok and r.error == "too_old" and a.serial == 0
    assert a.apply(fresh, now=now).ok
    # deleting the state file no longer lets the old policy back in
    (tmp_path / "d1.json").unlink()
    b = _agent(tmp_path, cp)
    assert b.apply(old, now=now).error == "too_old"
    # explicit opt-out restores the old behaviour (documented residual risk)
    c = _agent(tmp_path, cp, name="d2", max_policy_age_without_state=None)
    assert c.apply(old, now=now).ok
    # provisioned serial floor
    e = _agent(tmp_path, cp, name="d3", min_serial=10, max_policy_age_without_state=None)
    assert e.apply(fresh, now=now).error == "replay" and e.serial == 10
    assert e.apply(_policy(cp, serial=11, now=now), now=now).ok and e.serial == 11
    with pytest.raises(Exception):
        _agent(tmp_path, cp, name="d4", min_serial=-1)
    # once the device has state, the age limit no longer applies (serial check does)
    assert _agent(tmp_path, cp, name="d3").apply(_policy(cp, serial=12, now=now - 2 * 86400), now=now).ok


def test_report_with_unknown_field_is_malformed(tmp_path, cp):
    blob = _policy(cp)
    a = fleet.DeviceAgent("a", tmp_path / "a.json", cp.public_key, fleet="f1")
    a.apply(blob)
    r = json.loads(a.last_report_blob)
    r["report"]["note"] = "<img src=x>"
    d = fleet.verify_drill(fleet.aggregate(blob, [json.dumps(r)], cp), cp.public_key)
    assert d["totals"]["malformed"] == 1 and "img" not in json.dumps(d)


# --------------------------------------------------------------------------- security review fixes
def test_serial_jump_and_max_serial_rejected(tmp_path, cp):
    a = _agent(tmp_path, cp)
    r = a.apply(_policy(cp, serial=fleet.DEFAULT_MAX_SERIAL_STEP + 1))
    assert not r.ok and r.error == "serial_jump" and a.serial == 0
    assert a.apply(_policy(cp, serial=2)).ok           # later policies still work
    with pytest.raises(fleet.FleetError):
        fleet.make_policy("f1", fleet.MAX_SERIAL + 1)
    big = _agent(tmp_path, cp, name="d2", max_serial_step=None)
    assert big.apply(_policy(cp, serial=10 ** 9)).ok    # explicit opt-out


def test_signer_rotation_and_revocation(tmp_path, cp):
    nxt, other = LocalSigner.generate(), LocalSigner.generate()
    a = _agent(tmp_path, cp)
    assert a.apply(_policy(nxt, serial=1)).error == "bad_signature"      # not trusted yet
    # the current key announces current + next
    assert a.apply(_policy(cp, serial=1, signers=[cp.public_key, nxt.public_key])).ok
    assert a.apply(_policy(nxt, serial=2)).ok
    # the next key revokes the old one
    assert a.apply(_policy(nxt, serial=3, signers=[nxt.public_key])).ok
    assert a.apply(_policy(cp, serial=4)).error == "bad_signature"
    assert a.apply(_policy(other, serial=4)).error == "bad_signature"
    # the trusted set survives a restart, even though the provisioned pin is the old key
    b = _agent(tmp_path, cp)
    assert b.apply(_policy(cp, serial=4)).error == "bad_signature" and b.apply(_policy(nxt, serial=4)).ok


def test_policy_without_signers_is_unchanged_and_two_pins_accepted(tmp_path, cp):
    p = fleet.make_policy("f1", 1)
    assert "signers" not in p.to_dict()
    nxt = LocalSigner.generate()
    a = fleet.DeviceAgent("d1", tmp_path / "d1.json", [cp.public_key, nxt.public_key], fleet="f1")
    assert a.apply(_policy(nxt, serial=1)).ok and a.apply(_policy(cp, serial=2)).ok


def test_malformed_signers_rejected(cp):
    base = fleet.make_policy("f1", 1).to_dict()
    for bad in ([], ["!!"], ["QQ=="] * 2, ["QQ=="] * 5, [1]):
        with pytest.raises(fleet.FleetError):
            fleet.Policy.from_dict({**base, "signers": bad})


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_group_writable_state_refused(tmp_path, cp):
    a = _agent(tmp_path, cp)
    assert a.apply(_policy(cp, serial=1)).ok
    os.chmod(tmp_path / "d1.json", 0o664)
    with pytest.raises(fleet.ConfigurationError):
        _agent(tmp_path, cp)
