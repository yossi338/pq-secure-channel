"""Signed receipts: hash-chained log, tamper detection, single receipts, CLI and the OHTTP gateway hook."""
import argparse
import hashlib
import json
import sys
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from demo.backend_app import app as backend_app  # noqa: E402
from pqchannel import sign  # noqa: E402
from pqchannel.errors import InvalidSignatureError  # noqa: E402
from pqchannel.ohttp import GatewayKeys, KeyBundle, KeyRing  # noqa: E402
from pqchannel.ohttp_client import OHTTPClient  # noqa: E402
from pqchannel.ohttp_gateway import ClientRegistry, create_ohttp_gateway_app  # noqa: E402
from pqchannel.receipts import (GENESIS, MAX_LINE_BYTES, ReceiptError, ReceiptLog, canonical,  # noqa: E402
                                read_record, record_hash, request_content, verify_log, verify_receipt)
from pqchannel.receipts_cli import add_cli  # noqa: E402
from pqchannel.signers import LocalSigner  # noqa: E402


@pytest.fixture(scope="module")
def signer():
    return LocalSigner.generate()


def make_log(path, signer, n=5):
    with ReceiptLog(path, signer, fsync=False) as log:
        rs = [log.issue(f"meter-{i}", f"req-{i}", f"reading {i}".encode(), meta={"kind": "meter"})
              for i in range(n)]
    return rs


def lines(path):
    return Path(path).read_text().splitlines(keepends=True)


def write(path, ls):
    Path(path).write_text("".join(ls))


def first_error_line(res):
    return res.errors[0][0] if res.errors else None


# --------------------------------------------------------------------------- #
# Log and chain
# --------------------------------------------------------------------------- #
def test_chain_verifies_and_content_not_stored(tmp_path, signer):
    p = tmp_path / "r.jsonl"
    rs = make_log(p, signer)
    res = verify_log(p, signer.public_key)
    assert res.ok, res.errors
    assert (res.count, res.receipts, res.lines, res.last_seq) == (5, 5, 5, 4)
    assert res.head == rs[-1].hash and res.first_time <= res.last_time
    recs = [json.loads(x) for x in lines(p)]
    assert recs[0]["prev"] == GENESIS and recs[1]["prev"] == record_hash(recs[0])
    assert recs[2]["digest"] == "sha256:" + hashlib.sha256(b"reading 2").hexdigest()
    assert b"reading 2" not in p.read_bytes()
    assert set(recs[0]) == {"v", "log", "seq", "time", "subject", "request_id", "digest", "meta", "prev", "sig"}


def test_edit_field_detected_at_that_line(tmp_path, signer):
    p = tmp_path / "r.jsonl"
    make_log(p, signer)
    ls = lines(p)
    rec = json.loads(ls[2])
    rec["subject"] = "attacker"
    ls[2] = canonical(rec).decode() + "\n"
    write(p, ls)
    res = verify_log(p, signer.public_key)
    assert not res.ok and res.errors[0] == (3, "bad signature")
    assert any(ln == 4 and "broken chain" in m for ln, m in res.errors)


def test_delete_line_detected(tmp_path, signer):
    p = tmp_path / "r.jsonl"
    make_log(p, signer)
    ls = lines(p)
    del ls[1]
    write(p, ls)
    res = verify_log(p, signer.public_key)
    msgs = [m for ln, m in res.errors if ln == 2]
    assert first_error_line(res) == 2 and any("seq gap" in m for m in msgs) and any("broken chain" in m for m in msgs)
    assert all(ln == 2 for ln, _ in res.errors)  # resynchronises after the gap


def test_insert_line_detected(tmp_path, signer):
    p = tmp_path / "r.jsonl"
    make_log(p, signer)
    other = tmp_path / "o.jsonl"
    make_log(other, LocalSigner.generate(), n=2)
    ls = lines(p)
    ls.insert(2, lines(other)[1])            # foreign record, signed by someone else
    write(p, ls)
    res = verify_log(p, signer.public_key)
    assert first_error_line(res) == 3
    assert {m for ln, m in res.errors if ln == 3} >= {"bad signature"}

    ls = lines(tmp_path / "r.jsonl")
    ls = [x for i, x in enumerate(ls) if i != 2]  # back to the original
    ls.insert(3, ls[2])                      # duplicate a genuine line
    write(p, ls)
    res = verify_log(p, signer.public_key)
    assert first_error_line(res) == 4 and any("duplicate seq" in m for _, m in res.errors)


def test_reorder_detected(tmp_path, signer):
    p = tmp_path / "r.jsonl"
    make_log(p, signer)
    ls = lines(p)
    ls[1], ls[2] = ls[2], ls[1]
    write(p, ls)
    res = verify_log(p, signer.public_key)
    assert first_error_line(res) == 2 and not res.ok


def test_swapped_signer_detected(tmp_path, signer):
    p = tmp_path / "r.jsonl"
    make_log(p, LocalSigner.generate())      # whole log re-made by another key
    res = verify_log(p, signer.public_key)
    assert res.errors[0] == (1, "bad signature") and len(res.errors) == 5


def test_malformed_line_and_time_backwards(tmp_path, signer):
    p = tmp_path / "r.jsonl"
    make_log(p, signer)
    ls = lines(p)
    ls[1] = "{not json\n"
    write(p, ls)
    res = verify_log(p, signer.public_key)
    assert res.errors[0][0] == 2 and "malformed" in res.errors[0][1]

    # a correctly signed record whose clock went backwards
    p2 = tmp_path / "t.jsonl"
    with ReceiptLog(p2, signer, fsync=False) as log:
        log.issue("a", "1", b"x")
        log._time = 0
        import pqchannel.receipts as R
        orig = R.time.time
        R.time.time = lambda: orig() - 3600
        try:
            log.issue("a", "2", b"y")
        finally:
            R.time.time = orig
    res = verify_log(p2, signer.public_key)
    assert res.errors == [(2, "time goes backwards beyond tolerance")]


def test_tail_truncation_needs_anchor(tmp_path, signer):
    p = tmp_path / "r.jsonl"
    with ReceiptLog(p, signer, fsync=False) as log:
        for i in range(3):
            log.issue("d", str(i), b"c")
        cp = log.checkpoint()
        head_after_cp = log.head
        log.issue("d", "9", b"c")
    cp_file = tmp_path / "cp.json"
    cp_file.write_text(cp.to_json())
    assert cp.record["head"] == cp.record["prev"] and cp.record["count"] == 3 and cp.seq == 3
    assert verify_log(p, signer.public_key, expect_head=head_after_cp, checkpoint=cp_file.read_text()).ok

    write(p, lines(p)[:3])                   # drop the checkpoint and the last receipt
    assert verify_log(p, signer.public_key).ok  # plain chain cannot see this
    res = verify_log(p, signer.public_key, expect_head=head_after_cp)
    assert not res.ok and "not found" in res.errors[0][1]
    res = verify_log(p, signer.public_key, checkpoint=cp_file.read_text())
    assert not res.ok and "checkpoint seq 3 not found" in res.errors[0][1]
    forged = dict(cp.record, count=1)
    assert not verify_log(p, signer.public_key, checkpoint=canonical(forged).decode()).ok


def test_since_only_filters_reporting(tmp_path, signer):
    p = tmp_path / "r.jsonl"
    rs = make_log(p, signer, n=3)
    res = verify_log(p, signer.public_key, since=rs[1].record["time"])
    assert res.ok and res.count >= 1 and res.lines == 3 and res.head == rs[-1].hash
    res = verify_log(p, signer.public_key, since="2999-01-01T00:00:00Z")
    assert not res.ok and res.count == 0 and "no records" in res.errors[-1][1]


def test_since_does_not_skip_signature_of_forged_tail(tmp_path, signer):
    """Regression: a forged record older than --since used to be accepted and become the head."""
    p = tmp_path / "r.jsonl"
    rs = make_log(p, signer, n=2)
    last = rs[-1].record
    forged = dict(last, seq=2, prev=rs[-1].hash, request_id="forged", sig="AAAA")
    write(p, lines(p) + [canonical(forged).decode() + "\n"])
    res = verify_log(p, signer.public_key, since=last["time"] + 1)
    assert not res.ok and (3, "bad signature") in res.errors
    assert res.head == rs[-1].hash and res.head != record_hash(forged)


def test_non_canonical_lines_rejected(tmp_path, signer):
    """Regression: duplicate keys / re-encoded JSON used to verify because hashing re-encoded the record."""
    p = tmp_path / "r.jsonl"
    rs = make_log(p, signer, n=3)
    ls = lines(p)
    good = ls[1]
    write(p, ls[:1] + ['{"subject":"EVIL",' + good[1:]] + ls[2:])  # later duplicate wins in json.loads
    res = verify_log(p, signer.public_key)
    assert res.errors[0][0] == 2 and "duplicate key" in res.errors[0][1]
    write(p, ls[:1] + [json.dumps(json.loads(good)) + "\n"] + ls[2:])  # same record, other whitespace
    res = verify_log(p, signer.public_key)
    assert res.errors[0][0] == 2 and "canonical" in res.errors[0][1]
    one = rs[1].to_json()
    with pytest.raises(ReceiptError, match="duplicate"):
        verify_receipt('{"subject":"EVIL",' + one[1:], signer.public_key)
    with pytest.raises(ReceiptError, match="canonical"):
        verify_receipt(json.dumps(rs[1].record, indent=1), signer.public_key)
    assert verify_receipt(one + "\n", signer.public_key).hash == rs[1].hash
    write(p, ls[:-1] + [json.dumps(json.loads(ls[-1])) + "\n"])  # writer must not trust it either
    with pytest.raises(ReceiptError, match="does not verify"):
        ReceiptLog(p, signer)


def test_overlong_line_rejected_without_loading(tmp_path, signer, monkeypatch):
    p = tmp_path / "r.jsonl"
    make_log(p, signer, n=2)
    ls = lines(p)
    write(p, ls[:1] + ["x" * (3 * MAX_LINE_BYTES) + "\n"] + ls[1:])
    import pqchannel.receipts as R
    seen = []

    class Spy:
        def __init__(self, f):
            self.f = f

        def readline(self, size=-1):
            assert 0 < size <= MAX_LINE_BYTES + 1  # never an unbounded read
            out = self.f.readline(size)
            seen.append(len(out))
            return out

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.f.close()
    monkeypatch.setattr(R, "open", lambda *a, **kw: Spy(open(*a, **kw)), raising=False)
    res = verify_log(p, signer.public_key)
    assert res.errors[0] == (2, "malformed line: line too long") and res.lines == 3
    assert max(seen) <= MAX_LINE_BYTES + 1
    assert read_record(p, 1).record["request_id"] == "req-1"


# --------------------------------------------------------------------------- #
# Writer behaviour
# --------------------------------------------------------------------------- #
def test_recovery_after_reopen(tmp_path, signer):
    p = tmp_path / "r.jsonl"
    rs = make_log(p, signer, n=3)
    with ReceiptLog(p, signer, fsync=False) as log:
        assert (log.seq, log.head, log.log_id) == (2, rs[-1].hash, rs[0].record["log"])
        r = log.issue("x", "y", b"z")
        assert r.seq == 3 and r.record["prev"] == rs[-1].hash
    assert verify_log(p, signer.public_key).ok
    with pytest.raises(ReceiptError, match="log id"):
        ReceiptLog(p, signer, log_id="other")


def test_writer_time_never_goes_backwards(tmp_path, signer, monkeypatch):
    import pqchannel.receipts as R
    p = tmp_path / "r.jsonl"
    with ReceiptLog(p, signer, fsync=False) as log:
        a = log.issue("a", "1", b"x")
        orig = R.time.time
        monkeypatch.setattr(R.time, "time", lambda: orig() - 3600)  # NTP step back by an hour
        b = log.issue("a", "2", b"y")
    assert b.record["time"] == a.record["time"]
    assert verify_log(p, signer.public_key, time_tolerance_ms=0).ok


def test_refuses_to_append_on_bad_tail(tmp_path, signer):
    p = tmp_path / "r.jsonl"
    make_log(p, signer, n=2)
    with pytest.raises(ReceiptError, match="does not verify"):
        ReceiptLog(p, LocalSigner.generate())  # different key
    ls = lines(p)
    rec = json.loads(ls[-1])
    rec["digest"] = "sha256:" + "0" * 64
    write(p, ls[:-1] + [canonical(rec).decode() + "\n"])
    with pytest.raises(ReceiptError, match="does not verify"):
        ReceiptLog(p, signer)
    p.write_text("".join(ls)[:-1])           # torn write: no final newline
    with pytest.raises(ReceiptError, match="newline"):
        ReceiptLog(p, signer)


def test_input_limits(tmp_path, signer):
    with ReceiptLog(tmp_path / "r.jsonl", signer, fsync=False) as log:
        for bad in [dict(subject=""), dict(subject="a\nb"), dict(meta={"k": "v" * 300}),
                    dict(meta={str(i): "v" for i in range(17)}), dict(meta={"k": 1})]:
            kw = dict(subject="s", request_id="r", content=b"c", meta=None) | bad
            with pytest.raises(ReceiptError):
                log.issue(**kw)
        assert log.seq == -1


def test_thread_safe_and_two_writers(tmp_path, signer):
    p = tmp_path / "r.jsonl"
    a = ReceiptLog(p, signer, fsync=False)
    b = ReceiptLog(p, signer, fsync=False)  # e.g. gateway + `receipts checkpoint` in another process
    ts = [threading.Thread(target=lambda i=i: [a.issue("d", f"{i}-{j}", b"c") for j in range(5)]) for i in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    b.checkpoint()
    a.issue("d", "last", b"c")
    a.close()
    b.close()
    res = verify_log(p, signer.public_key)
    assert res.ok, res.errors
    assert (res.receipts, res.checkpoints) == (21, 1)


# --------------------------------------------------------------------------- #
# Single receipts
# --------------------------------------------------------------------------- #
def test_verify_single_receipt(tmp_path, signer):
    r = make_log(tmp_path / "r.jsonl", signer, n=2)[1]
    assert verify_receipt(r.to_json(), signer.public_key).seq == 1
    assert verify_receipt(r.to_json(), signer.public_key, content=b"reading 1").hash == r.hash
    with pytest.raises(ReceiptError, match="does not match"):
        verify_receipt(r.to_json(), signer.public_key, content=b"reading 2")
    with pytest.raises(InvalidSignatureError):
        verify_receipt(r.to_json(), LocalSigner.generate().public_key)
    with pytest.raises(InvalidSignatureError):
        verify_receipt(dict(r.record, time=r.record["time"] + 1), signer.public_key)
    with pytest.raises(ReceiptError):
        verify_receipt("[]", signer.public_key)


def test_pq_only_signer(tmp_path):
    s = LocalSigner(sign.generate_keypair(mode="pq").private_key)
    r = make_log(tmp_path / "r.jsonl", s, n=1)[0]
    assert verify_receipt(r.to_json(), s.public_key, b"reading 0")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def run_cli(argv):
    p = argparse.ArgumentParser(prog="pqchannel")
    add_cli(p.add_subparsers(dest="cmd", required=True))
    a = p.parse_args(argv)
    try:
        a.func(a)
    except SystemExit as e:
        return e.code or 0
    return 0


def test_cli(tmp_path, capsys):
    s = LocalSigner.generate()
    key, pub = s.save(tmp_path / "signer.json")
    log = tmp_path / "r.jsonl"
    make_log(log, s, n=3)
    assert run_cli(["receipts", "verify", "--log", str(log), "--pin", str(pub)]) == 0
    assert "OK" in capsys.readouterr().out
    cp = tmp_path / "cp.json"
    assert run_cli(["receipts", "checkpoint", "--log", str(log), "--signer", str(key), "--out", str(cp)]) == 0
    assert run_cli(["receipts", "verify", "--log", str(log), "--pin", str(pub), "--checkpoint", str(cp),
                    "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["checkpoints"] == 1 and out["last_seq"] == 3
    assert run_cli(["receipts", "show", "--log", str(log), "--seq", "1"]) == 0
    shown = json.loads(capsys.readouterr().out)
    rec = {k: v for k, v in shown.items() if k != "_hash"}
    rfile = tmp_path / "one.json"
    rfile.write_text(canonical(rec).decode() + "\n")
    cfile = tmp_path / "content"
    cfile.write_bytes(b"reading 1")
    assert run_cli(["receipts", "verify-one", "--receipt", str(rfile), "--pin", str(pub),
                    "--content-file", str(cfile)]) == 0
    assert "VALID" in capsys.readouterr().out
    cfile.write_bytes(b"reading X")
    assert run_cli(["receipts", "verify-one", "--receipt", str(rfile), "--pin", str(pub),
                    "--content-file", str(cfile)]) == 1
    write(log, lines(log)[:2])               # truncation, caught via the anchored checkpoint
    assert run_cli(["receipts", "verify", "--log", str(log), "--pin", str(pub), "--checkpoint", str(cp)]) == 1
    assert "not found" in capsys.readouterr().out


# --------------------------------------------------------------------------- #
# OHTTP gateway hook
# --------------------------------------------------------------------------- #
class GW:
    def __init__(self, receipts=None, fail_open=False, upstream=backend_app):
        self.signer = LocalSigner.generate()
        ring = KeyRing()
        ring.rotate()
        self.keys = GatewayKeys(keyring=ring, bundle=KeyBundle.create([k.config for k in ring.active()],
                                                                      self.signer).encode())
        self.client_key = sign.generate_keypair()
        reg = ClientRegistry()
        reg.add("meter-7", self.client_key.public_key, ["/api/"])
        kw = {} if receipts is None else dict(receipts=receipts, receipt_fail_open=fail_open)
        self.http = TestClient(create_ohttp_gateway_app(self.keys, upstream_app=upstream, clients=reg,
                                                        require_client_auth=False, **kw))

    def client(self, auth=True):
        kw = dict(client_id="meter-7", client_key=self.client_key.private_key) if auth else {}
        return OHTTPClient("http://testserver", self.signer.fingerprint(), http_client=self.http, **kw)


def test_gateway_issues_receipt(tmp_path, signer):
    p = tmp_path / "gw.jsonl"
    log = ReceiptLog(p, signer, fsync=False)
    gw = GW(receipts=log)
    body = {"account_id": "1001", "amount": 9, "description": "desk"}
    r = gw.client().post("/api/orders", json=body)
    assert r.status_code == 200 and r.json()["status"] == "received"
    seq, h = r.headers["pq-receipt"].split(":", 1)
    rec = json.loads(lines(p)[int(seq)])
    assert record_hash(rec) == h and rec["subject"] == "meter-7" and len(rec["request_id"]) == 32
    b64 = r.headers["pq-receipt-record"]
    assert set(b64) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
    held = verify_receipt(b64, signer.public_key)  # the client can prove it without the log
    assert held.hash == h and held.to_json() + "\n" == lines(p)[int(seq)]
    assert rec["meta"] == {"status": "200", "path": "/api/orders"}
    raw = json.dumps(body, ensure_ascii=False).encode()
    verify_receipt(rec, signer.public_key, content=request_content("POST", "/api/orders", raw))
    assert b"desk" not in p.read_bytes()
    r2 = gw.client(auth=False).get("/api/accounts/1001")
    assert r2.headers["pq-receipt"].startswith("1:sha256:")
    b64file = tmp_path / "held.b64"
    b64file.write_text(r.headers["pq-receipt-record"] + "\n")
    pubfile = tmp_path / "s.pub.json"
    from pqchannel.signers import public_record
    pubfile.write_text(json.dumps(public_record(signer.public_key)))
    bodyfile = tmp_path / "body"
    bodyfile.write_bytes(raw)
    assert run_cli(["receipts", "verify-one", "--receipt", str(b64file), "--pin", str(pubfile),
                    "--content-file", str(bodyfile), "--http-method", "POST", "--http-path", "/api/orders"]) == 0
    assert json.loads(lines(p)[1])["subject"] == "-"
    log.close()
    assert verify_log(p, signer.public_key).ok


def test_gateway_upstream_cannot_inject_receipt_header(tmp_path, signer):
    from fastapi import FastAPI
    from fastapi.responses import Response
    up = FastAPI()

    @up.get("/api/x")
    async def _x():
        return Response("hi", headers={"pq-receipt": "999:sha256:" + "0" * 64, "pq-receipt-record": "e30"})
    with ReceiptLog(tmp_path / "gw.jsonl", signer, fsync=False) as log:
        r = GW(receipts=log, upstream=up).client().get("/api/x")
        assert r.headers.get_list("pq-receipt") == [f"0:{log.head}"]
        assert len(r.headers.get_list("pq-receipt-record")) == 1
        assert verify_receipt(r.headers["pq-receipt-record"], signer.public_key).hash == log.head


class _Broken:
    def issue(self, *a, **kw):
        raise OSError("disk full at /secret/path")


def test_gateway_receipt_failure_fail_closed_and_open(caplog):
    from pqchannel.ohttp_client import ReceiptUnavailableError
    with pytest.raises(ReceiptUnavailableError) as e:
        GW(receipts=_Broken()).client().get("/api/accounts/1001")
    # the client learns the request WAS executed, so it does not resend it under a new request id
    assert e.value.upstream_status == 200 and "do not resend" in str(e.value)
    assert "Israel" not in str(e.value) and "secret" not in str(e.value) and "secret" not in caplog.text
    r = GW(receipts=_Broken(), fail_open=True).client().get("/api/accounts/1001")
    assert r.status_code == 200 and "pq-receipt" not in r.headers and "pq-receipt-record" not in r.headers


def test_gateway_default_unchanged():
    r = GW().client().get("/api/accounts/1001")
    assert r.status_code == 200 and "pq-receipt" not in r.headers and "pq-receipt-record" not in r.headers
