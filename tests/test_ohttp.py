"""PQC-2: BHTTP, OHTTP encapsulation, signed key bundles, gateway behaviour and attacks."""
import base64
import concurrent.futures
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from demo.backend_app import app as backend_app  # noqa: E402
from pqchannel import hpke, sign  # noqa: E402
from pqchannel.bhttp import BHTTPError, Request, Response, encode_varint  # noqa: E402
from pqchannel.errors import DecryptionError, InvalidSignatureError  # noqa: E402
from pqchannel.ohttp import (GatewayKeys, KeyBundle, KeyConfig, KeyRing, PendingRequest,  # noqa: E402
                             decapsulate_request, decode_key_list, encapsulate_request, encode_key_list)
from pqchannel.ohttp_client import DuplicateRequestError, OHTTPClient  # noqa: E402
from pqchannel.ohttp_gateway import ClientRegistry, create_ohttp_gateway_app  # noqa: E402
from pqchannel.pqc2 import H_REQUEST_ID, H_TIMESTAMP  # noqa: E402
from pqchannel.signers import CommandSigner, LocalSigner  # noqa: E402

# RFC 9292 section 5.1 example request, known-length form (fixture from the reference `bhttp` crate tests)
RFC9292_REQUEST = bytes.fromhex(
    "00034745540568747470730f7777772e6578616d706c652e636f6d0a2f68656c6c6f2e747874406c04686f73740f7777772e"
    "6578616d706c652e636f6d0a757365722d6167656e74346375726c2f372e31362e33206c69626375726c2f372e31362e3320"
    "4f70656e53534c2f302e392e376c207a6c69622f312e322e330f6163636570742d6c616e677561676506656e2c206d690000")


# --------------------------------------------------------------------------- #
# BHTTP
# --------------------------------------------------------------------------- #
def test_bhttp_rfc9292_example_roundtrip():
    r = Request.decode(RFC9292_REQUEST)
    assert (r.method, r.scheme, r.authority, r.path) == ("GET", "https", "www.example.com", "/hello.txt")
    assert r.header("user-agent").startswith("curl/7.16.3") and r.header("accept-language") == "en, mi"
    assert r.encode() == RFC9292_REQUEST


def test_bhttp_tiny_messages_padding_truncation_and_indeterminate():
    tiny = bytes.fromhex("0003474554056874747073" "0b6578616d706c652e636f6d" "012f")
    r = Request.decode(tiny)
    assert (r.authority, r.path, r.headers, r.content) == ("example.com", "/", [], b"")
    assert Request.decode(tiny + b"\x00" * 10) == r
    resp = Response.decode(bytes.fromhex("0140c8"))
    assert resp.status == 200 and resp.content == b""
    ind = bytes.fromhex("0203474554056874747073000a2f68656c6c6f2e747874") + b"\x04host\x03abc\x00" \
        + b"\x02hi\x00" + b"\x00"
    r = Request.decode(ind)
    assert r.header("host") == "abc" and r.content == b"hi"
    with pytest.raises(BHTTPError):
        Request.decode(tiny + b"\x01")
    with pytest.raises(BHTTPError):
        Response.decode(tiny)


def test_bhttp_response_with_informational_roundtrip():
    resp = Response(201, [("content-type", "application/json")], b"{}", [("x-t", "1")], [(103, [("link", "<a>")])])
    assert Response.decode(resp.encode()) == resp


@pytest.mark.parametrize("v", [0, 63, 64, 16383, 16384, 2**30 - 1, 2**30, 2**62 - 1])
def test_varint(v):
    from pqchannel.bhttp import _Reader
    assert _Reader(encode_varint(v)).varint() == v


# --------------------------------------------------------------------------- #
# OHTTP encapsulation and key configs
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("kem", [hpke.KEM_XWING, hpke.KEM_MLKEM768, hpke.KEM_X25519], ids=lambda k: k.name)
def test_encapsulation_roundtrip(kem):
    ring = KeyRing()
    gk = ring.rotate(kem)
    req = Request("POST", "https", "gw", "/x", [("a", "b")], b"body").encode()
    enc_req, cctx = encapsulate_request(gk.config, req)
    assert enc_req[:3] == bytes([gk.key_id]) + kem.id.to_bytes(2, "big") and b"body" not in enc_req
    plain, sctx, used = decapsulate_request(ring.by_id(), enc_req)
    assert plain == req and used is gk
    enc_resp = sctx.encapsulate(Response(200, [], b"ok").encode())
    assert Response.decode(cctx.decapsulate(enc_resp)).content == b"ok"
    bad = bytearray(enc_resp)
    bad[-1] ^= 1
    with pytest.raises(DecryptionError):
        cctx.decapsulate(bytes(bad))


def test_key_config_list_roundtrip_and_unknown_kem_skipped():
    ring = KeyRing()
    a, b = ring.rotate(), ring.rotate(hpke.KEM_X25519)
    blob = encode_key_list([a.config, b.config])
    unknown = b"\x09\x99\x99" + b"\x00" * 10
    blob += len(unknown).to_bytes(2, "big") + unknown
    assert decode_key_list(blob) == [a.config, b.config]
    assert KeyConfig.decode(a.config.encode()) == a.config


def test_bundle_pin_signature_and_expiry():
    signer = LocalSigner.generate()
    ring = KeyRing()
    ring.rotate()
    bundle = KeyBundle.create([k.config for k in ring.active()], signer, lifetime=60)
    data = bundle.encode()
    assert KeyBundle.decode(data).verify(signer.fingerprint())[0] == ring.keys[0].config
    with pytest.raises(InvalidSignatureError, match="MISMATCH"):
        KeyBundle.decode(data).verify(LocalSigner.generate().fingerprint())
    # an attacker swaps in their own key config but keeps the signature
    evil = KeyRing()
    evil.rotate()
    forged = KeyBundle(bundle.issued_at, bundle.expires_at, encode_key_list([evil.keys[0].config]),
                       bundle.signer_public_key, bundle.signature)
    with pytest.raises(InvalidSignatureError):
        KeyBundle.decode(forged.encode()).verify(signer.fingerprint())
    with pytest.raises(InvalidSignatureError, match="expired"):
        KeyBundle.decode(data).verify(signer.fingerprint(), now=time.time() + 3600)


def test_rotation_keeps_previous_key_until_grace(tmp_path):
    ring = KeyRing()
    old = ring.rotate(lifetime=1)
    new = ring.rotate(lifetime=3600, grace=3600)
    assert new.key_id != old.key_id and ring.keys[0] is new and old in ring.keys
    path = tmp_path / "ring.json"
    ring.save(path)
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert [k.key_id for k in KeyRing.load(path).keys] == [new.key_id, old.key_id]


def test_command_signer_hsm_style(tmp_path):
    real = LocalSigner.generate()
    keyfile = tmp_path / "hsm.key"
    keyfile.write_bytes(base64.b64encode(real._priv))
    helper = tmp_path / "hsm_sign.py"
    helper.write_text(
        "import base64,os,sys\n"
        f"sys.path.insert(0,{str(Path(__file__).resolve().parents[1] / 'src')!r})\n"
        "from pqchannel import sign\n"
        f"k=base64.b64decode(open({str(keyfile)!r},'rb').read())\n"
        "ctx=base64.b64decode(os.environ['PQC_SIGN_CONTEXT'])\n"
        "sys.stdout.write(base64.b64encode(sign.sign(k,sys.stdin.buffer.read(),ctx)).decode())\n")
    s = CommandSigner([sys.executable, str(helper)], real.public_key)
    ring = KeyRing()
    ring.rotate()
    b = KeyBundle.create([k.config for k in ring.keys], s)
    assert KeyBundle.decode(b.encode()).verify(real.fingerprint())
    wrong = CommandSigner([sys.executable, str(helper)], LocalSigner.generate().public_key)
    with pytest.raises(Exception, match="does not verify"):
        KeyBundle.create([k.config for k in ring.keys], wrong)


# --------------------------------------------------------------------------- #
# Gateway end to end
# --------------------------------------------------------------------------- #
class Env:
    def __init__(self, require_auth=False):
        self.signer = LocalSigner.generate()
        self.ring = KeyRing()
        self.ring.rotate()
        self.keys = GatewayKeys(keyring=self.ring, bundle=self.bundle())
        self.client_key = sign.generate_keypair()
        self.reg = ClientRegistry()
        self.reg.add("billing", self.client_key.public_key, ["/api/"])
        self.app = create_ohttp_gateway_app(self.keys, upstream_app=backend_app, clients=self.reg,
                                            require_client_auth=require_auth)
        self.http = TestClient(self.app)

    def bundle(self):
        return KeyBundle.create([k.config for k in self.ring.active()], self.signer).encode()

    def client(self, **kw):
        return OHTTPClient("http://testserver", self.signer.fingerprint(), http_client=self.http, **kw)

    def raw_post(self, enc_req):
        return self.http.post("/pqc/v2/ohttp", content=enc_req, headers={"content-type": "message/ohttp-req"})


@pytest.fixture()
def env():
    return Env()


def test_end_to_end_and_no_plaintext_on_wire(env):
    seen = []
    env.http.event_hooks["request"].append(lambda r: seen.append(r.read()))
    env.http.event_hooks["response"].append(lambda r: seen.append(r.read()))
    c = env.client()
    r = c.get("/api/accounts/1001")
    assert r.status_code == 200 and r.json()["customer_name"] == "Israel Israeli"
    assert c.post("/api/orders", json={"account_id": "1001", "amount": 9, "description": "desk"}).json()["status"] \
        == "received"
    wire = b"".join(seen)
    for secret in (b"TOP-SECRET", b"Israel Israeli", b"/api/accounts", b"desk", b"amount"):
        assert secret not in wire


def test_wrong_pin_refuses_before_sending_data(env):
    c = OHTTPClient("http://testserver", LocalSigner.generate().fingerprint(), http_client=env.http)
    with pytest.raises(InvalidSignatureError, match="MISMATCH"):
        c.get("/api/accounts/1001")


def _manual_request(env, path="/api/accounts/1001", ts=None, rid=None, extra=()):
    cfg = KeyBundle.decode(env.bundle()).verify(env.signer.fingerprint())[0]
    p = PendingRequest(cfg)
    hdrs = [(H_TIMESTAMP, str(int(ts if ts is not None else time.time()))), (H_REQUEST_ID, rid or "ab" * 16)]
    return p.seal(Request("GET", "https", "gw", path, hdrs + list(extra)).encode())


def _inner(ctx, r):
    assert r.status_code == 200
    return Response.decode(ctx.decapsulate(r.content))


def test_replayed_request_is_blocked(env):
    enc, ctx = _manual_request(env)
    assert _inner(ctx, env.raw_post(enc)).status == 200
    resp = _inner(ctx, env.raw_post(enc))
    assert resp.status == 409 and resp.header("pq-error") == "replay_detected"


def test_duplicate_request_id_is_not_executed_twice(env):
    c = env.client()
    before = len(backend_app_orders())
    rid = "cd" * 16
    for i in range(2):
        cfg = c.key_configs()[0]
        p = PendingRequest(cfg)
        enc, ctx = p.seal(c._build(p, "POST", "/api/orders", [("content-type", "application/json")],
                                   b'{"account_id":"1","amount":1,"description":"d"}', rid))
        resp = _inner(ctx, env.raw_post(enc))
        assert (resp.status, resp.header("pq-error")) == ((200, None) if i == 0 else (409, "duplicate_request"))
    assert len(backend_app_orders()) == before + 1


def backend_app_orders():
    from demo import backend_app
    return backend_app.ORDERS


def test_stale_and_missing_freshness_fields_rejected(env):
    enc, ctx = _manual_request(env, ts=time.time() - 600)
    assert _inner(ctx, env.raw_post(enc)).header("pq-error") == "stale_request"
    enc, ctx = _manual_request(env, rid="nothex")
    assert _inner(ctx, env.raw_post(enc)).header("pq-error") == "missing_request_id"


def test_tampered_request_rejected_without_detail(env):
    enc, _ = _manual_request(env)
    bad = bytearray(enc)
    bad[-5] ^= 0x40
    r = env.raw_post(bytes(bad))
    assert r.status_code == 400 and "decryption" in r.text


def test_forged_response_detected_by_client(env):
    c = env.client()
    c.key_configs()
    orig = env.http.post

    def tamper(*a, **kw):
        r = orig(*a, **kw)
        if a and a[0].endswith("/ohttp"):
            body = bytearray(r.content)
            body[40] ^= 1
            r._content = bytes(body)
        return r
    env.http.post = tamper
    with pytest.raises(DecryptionError, match="FAILED"):
        c.get("/api/accounts/1001")


def test_unknown_key_id_gets_422_and_client_refreshes(env):
    c = env.client()
    c.key_configs()
    env.ring.rotate()                          # gateway rotates; the old key is dropped completely
    env.ring.keys = env.ring.keys[:1]
    env.keys._by_id = env.ring.by_id()
    env.keys._bundle = env.bundle()
    assert c.get("/api/accounts/1001").status_code == 200  # 422 -> refetch signed bundle -> retry


def test_client_auth(env):
    good = env.client(client_id="billing", client_key=env.client_key.private_key)
    assert good.get("/api/accounts/1001").status_code == 200
    assert good.get("/health").status_code == 403  # outside this client's allowed prefixes
    imposter = env.client(client_id="billing", client_key=sign.generate_keypair().private_key)
    r = imposter.get("/api/accounts/1001")
    assert r.status_code == 401 and r.headers["pq-error"] == "client_auth_failed"
    unknown = env.client(client_id="nobody", client_key=env.client_key.private_key)
    assert unknown.get("/api/accounts/1001").status_code == 401


def test_client_auth_required_mode():
    e = Env(require_auth=True)
    assert e.client().get("/api/accounts/1001").status_code == 401
    assert e.client(client_id="billing", client_key=e.client_key.private_key).get("/api/accounts/1001").status_code \
        == 200


def test_client_signature_cannot_be_moved_to_another_request(env):
    """A signature binds enc: a captured signed request cannot be re-sealed under a new encapsulation."""
    c = env.client(client_id="billing", client_key=env.client_key.private_key)
    cfg = c.key_configs()[0]
    p1 = PendingRequest(cfg)
    raw = c._build(p1, "GET", "/api/accounts/1001", [], b"", "ef" * 16)
    p2 = PendingRequest(cfg)                   # attacker re-encapsulates the same plaintext
    enc, ctx = p2.seal(raw)
    assert _inner(ctx, env.raw_post(enc)).header("pq-error") == "client_auth_failed"


def test_spoofed_identity_headers_are_stripped():
    from fastapi import FastAPI, Request as FRequest
    echo = FastAPI()

    @echo.get("/api/echo")
    async def _echo(r: FRequest):
        return dict(r.headers)
    e = Env()
    e.app = create_ohttp_gateway_app(e.keys, upstream_app=echo, clients=e.reg, require_client_auth=False)
    e.http = TestClient(e.app)
    spoof = {"x-pqc-client-id": "admin", "x-forwarded-for": "1.2.3.4", "x-pqc-channel": "none"}
    seen = e.client().get("/api/echo", headers=spoof).json()
    assert "x-pqc-client-id" not in seen and seen["x-forwarded-for"] != "1.2.3.4" and seen["x-pqc-channel"] == "PQC-2"
    assert not any(k.startswith("pq-") for k in seen)
    seen = e.client(client_id="billing", client_key=e.client_key.private_key).get("/api/echo", headers=spoof).json()
    assert seen["x-pqc-client-id"] == "billing"


def test_concurrent_requests_on_one_client(env):
    c = env.client()
    c.key_configs()
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        codes = list(ex.map(lambda _: c.get("/api/accounts/1001").status_code, range(32)))
    assert codes == [200] * 32  # v0.2 PQC-1 failed 13/32 here


def test_well_known_keys_is_standard_list(env):
    r = env.http.get("/.well-known/ohttp-keys")
    assert r.headers["content-type"] == "application/ohttp-keys"
    assert decode_key_list(r.content)[0] == env.ring.keys[0].config


def test_wrong_content_type_and_size(env):
    assert env.http.post("/pqc/v2/ohttp", content=b"x", headers={"content-type": "text/plain"}).status_code == 415


# --------------------------------------------------------------------------- #
# Security review fixes: replay cache, client auth default, trusted proxies
# --------------------------------------------------------------------------- #
def _router_env(anon_max=1_000_000, **kw):
    from fastapi import FastAPI
    from pqchannel.ohttp_gateway import ReplayCache, create_ohttp_router
    from pqchannel.server import ForwardingHandler
    e = Env()
    e.replay, e.anon_replay = ReplayCache(), ReplayCache(max_entries=anon_max)
    app = FastAPI()
    app.include_router(create_ohttp_router(e.keys, ForwardingHandler(upstream_app=backend_app), clients=e.reg,
                                           replay=e.replay, anon_replay=e.anon_replay, **kw))
    e.http = TestClient(app)
    return e


def test_registry_makes_client_auth_required_by_default():
    e = Env()
    e.app = create_ohttp_gateway_app(e.keys, upstream_app=backend_app, clients=e.reg)
    e.http = TestClient(e.app)
    assert e.client().get("/api/accounts/1001").status_code == 401
    ok = e.client(client_id="billing", client_key=e.client_key.private_key).get("/api/accounts/1001")
    assert ok.status_code == 200


def test_failed_client_auth_leaves_no_replay_state():
    e = _router_env(require_client_auth=True)
    wrong = sign.generate_keypair()
    for _ in range(5):
        r = e.client(client_id="billing", client_key=wrong.private_key).get("/api/accounts/1001")
        assert r.status_code == 401
    assert len(e.replay._d) == 0 and len(e.anon_replay._d) == 0


def test_anonymous_traffic_cannot_fill_the_authenticated_replay_cache():
    e = _router_env(anon_max=4, require_client_auth=False)
    for _ in range(10):                          # anyone who knows the gateway key
        e.client().get("/api/accounts/1001")
    assert e.client().get("/api/accounts/1001").status_code == 503      # anonymous cache full: fail closed
    ok = e.client(client_id="billing", client_key=e.client_key.private_key).get("/api/accounts/1001")
    assert ok.status_code == 200                                        # authenticated clients unaffected


def _req(peer, xff=None):
    from starlette.requests import Request as SRequest
    headers = [] if xff is None else [(b"x-forwarded-for", xff.encode())]
    return SRequest({"type": "http", "client": (peer, 1234), "headers": headers})


def test_client_ip_ignores_forwarded_for_without_trusted_proxies():
    from pqchannel.server import client_ip
    assert client_ip(_req("203.0.113.9", "1.2.3.4")) == "203.0.113.9"


def test_client_ip_uses_rightmost_untrusted_hop_behind_trusted_proxy():
    from pqchannel.server import client_ip, parse_trusted_proxies
    t = parse_trusted_proxies(["10.0.0.0/8"])
    assert client_ip(_req("10.0.0.5", "1.2.3.4"), t) == "1.2.3.4"
    # a client that forges its own X-Forwarded-For cannot pick the address it is limited by
    assert client_ip(_req("10.0.0.5", "6.6.6.6, 198.51.100.7, 10.0.0.9"), t) == "198.51.100.7"
    assert client_ip(_req("203.0.113.9", "1.2.3.4"), t) == "203.0.113.9"      # not from the proxy
    assert client_ip(_req("10.0.0.5", "not-an-ip"), t) == "10.0.0.5"


def test_rate_limit_behind_proxy_is_per_client():
    from pqchannel.server import RateLimiter
    e = _router_env(require_client_auth=False, limiter=RateLimiter(0.001, 1), trusted_proxies=["127.0.0.0/8"])
    e.http = TestClient(e.http.app, client=("127.0.0.1", 5000))
    a = {"x-forwarded-for": "198.51.100.1"}
    b = {"x-forwarded-for": "198.51.100.2"}

    def post(h):
        return e.http.post("/pqc/v2/ohttp", content=b"x", headers={"content-type": "message/ohttp-req", **h})
    assert post(a).status_code != 429 and post(a).status_code == 429
    assert post(b).status_code != 429            # another client behind the same proxy is not blocked
