"""Command line interface.

PQC-2 (recommended, Oblivious HTTP + X-Wing):
  signer-keygen, ohttp-rotate, ohttp-serve, ohttp-request, client-keygen, clients-add, tls-check
PQC-1 (v0.2 custom protocol, kept for comparison / forward secrecy per session):
  keygen, fingerprint, serve, request
Developer API: info
Prototypes: exposure (map where data is exposed), edge (wrap legacy TCP devices), fleet (signed
  fleet-wide algorithm switch + drill), receipts (signed, hash-chained receipts)
"""
from __future__ import annotations

import argparse
import json
import logging
import sys


def cmd_keygen(a):
    from .crypto import IdentityKey
    from .errors import ConfigurationError
    from .keys import save_identity

    try:
        priv, pub = save_identity(IdentityKey.generate(), a.out, overwrite=a.force)
    except ConfigurationError as exc:
        sys.exit(f"error: {exc} (use --force to replace it; all clients must then re-pin)")
    fp = json.loads(pub.read_text())["fingerprint"]
    print(f"private identity : {priv}  (keep secret, mode 0600)")
    print(f"public identity  : {pub}")
    print(f"fingerprint      : {fp}")
    print("\nGive the fingerprint to clients out-of-band (config / deployment pipeline).")


def cmd_fingerprint(a):
    from .keys import load_public_identity

    print(load_public_identity(a.file).fingerprint())


def cmd_serve(a):
    import uvicorn

    from .keys import load_identity
    from .server import DEFAULT_METHODS, create_gateway_app

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    identity = load_identity(a.identity)
    app = create_gateway_app(
        identity, upstream_url=a.upstream, session_ttl=a.session_ttl,
        allowed_prefixes=tuple(a.allow_prefix or ["/"]),
        allowed_methods=tuple(a.allow_method or DEFAULT_METHODS),
        max_message_bytes=a.max_body, handshake_rate=a.handshake_rate, max_sessions=a.max_sessions,
        trusted_proxies=a.trusted_proxy or ())
    print(f"PQC-1 gateway -> upstream {a.upstream}  (allowed paths: {', '.join(a.allow_prefix or ['/'])})")
    print(f"server fingerprint: {identity.public().fingerprint()}")
    uvicorn.run(app, host=a.host, port=a.port, ssl_certfile=a.tls_cert, ssl_keyfile=a.tls_key, log_level="warning")


def cmd_request(a):
    from .client import PQClient

    verify = a.cacert if a.cacert else (not a.insecure_tls)
    with PQClient(a.url, a.fingerprint, verify=verify) as c:
        r = c.request(a.method, a.path, data=a.data,
                      headers={"content-type": "application/json"} if a.data else None)
        print(f"HTTP {r.status_code}", file=sys.stderr)
        print(r.text)


def cmd_info(a):
    from .info import current_settings, sizes

    print("effective settings:", json.dumps(current_settings()))
    print(f"\n{'type':<10} {'scheme':<22} {'mode':<7} {'pub':>6} {'priv':>6} {'ct/sig':>7}")
    for r in sizes():
        print(f"{r['type']:<10} {r['scheme']:<22} {r['mode']:<7} {r['public_key']:>6} {r['private_key']:>6} "
              f"{r['ciphertext_or_signature']:>7}")
    print("\n(raw algorithm bytes; every encoded object adds a 5-byte header)")


# --------------------------------------------------------------------------- #
# PQC-2
# --------------------------------------------------------------------------- #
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


def cmd_signer_keygen(a):
    from .errors import ConfigurationError
    from .signers import LocalSigner

    try:
        priv, pub = LocalSigner.generate().save(a.out, overwrite=a.force)
    except ConfigurationError as exc:
        sys.exit(f"error: {exc}")
    fp = json.loads(pub.read_text())["fingerprint"]
    if a.cmd == "client-keygen":
        print(f"private client key : {priv}  (keep secret on the client; mode 0600)")
        print(f"public client key  : {pub}   <- add to the gateway with `pqchannel clients-add`")
        return
    print(f"private signer : {priv}  (keep offline / in an HSM; mode 0600)")
    print(f"public signer  : {pub}")
    print(f"fingerprint    : {fp}   <- clients pin this")


def cmd_ohttp_rotate(a):
    from pathlib import Path

    from . import hpke
    from .ohttp import KeyBundle, KeyRing

    kem = {"xwing": hpke.KEM_XWING, "mlkem768": hpke.KEM_MLKEM768, "mlkem1024": hpke.KEM_MLKEM1024,
           "mlkem1024-p384": hpke.KEM_MLKEM1024_P384, "x25519": hpke.KEM_X25519}[a.kem]
    ring = KeyRing.load(a.keyring) if Path(a.keyring).exists() else KeyRing()
    k = ring.rotate(kem, lifetime=a.lifetime, grace=a.grace)
    signer = _signer(a)
    bundle = KeyBundle.create([x.config for x in ring.active()], signer, lifetime=a.lifetime)
    ring.save(a.keyring)
    tmp = Path(a.out + ".tmp")
    tmp.write_bytes(bundle.encode())
    tmp.replace(a.out)
    print(f"new key id {k.key_id} ({kem.name}), {len(ring.keys)} key(s) in {a.keyring}")
    print(f"signed bundle -> {a.out} (valid {a.lifetime}s); the gateway reloads it automatically")


def cmd_ohttp_serve(a):
    import uvicorn

    from .ohttp import GatewayKeys
    from .ohttp_gateway import ClientRegistry, create_ohttp_gateway_app
    from .server import DEFAULT_METHODS

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    keys = GatewayKeys(a.keyring, a.bundle)
    clients = ClientRegistry.load(a.clients) if a.clients else None
    if a.require_client_auth and a.allow_unsigned:
        raise SystemExit("--require-client-auth and --allow-unsigned contradict each other")
    require_auth = bool(clients and clients.clients) and not a.allow_unsigned
    receipts = None
    if a.receipts_log:
        from .receipts import ReceiptLog

        signer = _signer(a)
        if not a.signer_cmd:
            print("WARNING: the receipt signing key is on the gateway host, next to the log; whoever takes "
                  "the host can forge receipts. Use --signer-cmd with an HSM/KMS for real proof "
                  "(docs/RECEIPTS.md).", file=sys.stderr)
        receipts = ReceiptLog(a.receipts_log, signer, fsync=not a.receipts_no_fsync)
    app = create_ohttp_gateway_app(
        keys, upstream_url=a.upstream, clients=clients, require_client_auth=require_auth or a.require_client_auth,
        allowed_prefixes=tuple(a.allow_prefix or ["/"]), allowed_methods=tuple(a.allow_method or DEFAULT_METHODS),
        max_message_bytes=a.max_body, window=a.window, rate=a.rate,
        receipts=receipts, receipt_fail_open=a.receipts_fail_open, trusted_proxies=a.trusted_proxy or ())
    if receipts is not None:
        print(f"signed receipts -> {a.receipts_log} ({'fail-open' if a.receipts_fail_open else 'fail-closed'})")
    print(f"PQC-2 (OHTTP + X-Wing) gateway -> upstream {a.upstream}; {len(keys.by_id)} key(s); "
          f"client auth {'REQUIRED' if (require_auth or a.require_client_auth) else ('optional' if clients else 'off')}")
    uvicorn.run(app, host=a.host, port=a.port, ssl_certfile=a.tls_cert, ssl_keyfile=a.tls_key, log_level="warning")


def cmd_ohttp_request(a):
    import base64

    from .ohttp_client import OHTTPClient

    key = None
    if a.client_key:
        key = base64.b64decode(json.loads(open(a.client_key).read())["private_key"])
    verify = a.cacert if a.cacert else (not a.insecure_tls)
    with OHTTPClient(a.url, a.fingerprint, client_id=a.client_id, client_key=key, verify=verify) as c:
        r = c.request(a.method, a.path, data=a.data,
                      headers={"content-type": "application/json"} if a.data else None)
        print(f"HTTP {r.status_code}", file=sys.stderr)
        print(r.text)


def cmd_clients_add(a):
    import base64
    from pathlib import Path

    from .signers import load_public

    path = Path(a.clients)
    d = json.loads(path.read_text()) if path.exists() else {"clients": {}}
    d["clients"][a.id] = {"public_key": base64.b64encode(load_public(a.pub)).decode(),
                          "allow_prefixes": a.allow_prefix or ["/"]}
    path.write_text(json.dumps(d, indent=2))
    print(f"client {a.id!r} allowed for {', '.join(a.allow_prefix or ['/'])} in {path}")


def cmd_tls_check(a):
    from .tlscheck import check

    ok = check(a.target, a.openssl)
    sys.exit(0 if ok else 1)


def main(argv=None):
    p = argparse.ArgumentParser(prog="pqchannel", description="Post-quantum crypto toolkit and secure channel (PQC-1)")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="generate a channel server identity (Ed25519 + ML-DSA-65)")
    k.add_argument("--out", default="server_identity.json")
    k.add_argument("--force", action="store_true", help="overwrite an existing identity")
    k.set_defaults(func=cmd_keygen)

    f = sub.add_parser("fingerprint", help="print the fingerprint of an identity file")
    f.add_argument("file")
    f.set_defaults(func=cmd_fingerprint)

    s = sub.add_parser("serve", help="run the PQ gateway in front of an upstream service")
    s.add_argument("--identity", required=True)
    s.add_argument("--upstream", required=True, help="e.g. http://127.0.0.1:8080")
    s.add_argument("--host", default="127.0.0.1",
                   help="listen address (default loopback; 0.0.0.0 to listen on all interfaces)")
    s.add_argument("--port", type=int, default=9443)
    s.add_argument("--tls-cert")
    s.add_argument("--tls-key")
    s.add_argument("--session-ttl", type=int, default=900)
    s.add_argument("--allow-prefix", action="append", help="allowed upstream path prefix (repeatable; default /)")
    s.add_argument("--allow-method", action="append", help="allowed HTTP method (repeatable)")
    s.add_argument("--max-body", type=int, default=10 * 1024 * 1024, help="max request/response bytes")
    s.add_argument("--handshake-rate", type=float, default=20.0, help="handshakes/sec per client IP (0 = off)")
    s.add_argument("--max-sessions", type=int, default=10_000)
    s.add_argument("--trusted-proxy", action="append", metavar="CIDR",
                   help="reverse proxy whose X-Forwarded-For is believed for rate limits and logs (repeatable)")
    s.set_defaults(func=cmd_serve)

    r = sub.add_parser("request", help="send one request through the secure channel")
    r.add_argument("--url", required=True)
    r.add_argument("--fingerprint", required=True)
    r.add_argument("--method", default="GET")
    r.add_argument("--path", required=True)
    r.add_argument("--data")
    r.add_argument("--cacert")
    r.add_argument("--insecure-tls", action="store_true", help="skip TLS verification (PQC layer still protects)")
    r.set_defaults(func=cmd_request)

    def signer_args(x):
        x.add_argument("--signer", help="local signer key file (dev)")
        x.add_argument("--signer-env", help="env var holding the base64 signer key (or VAR_FILE)")
        x.add_argument("--signer-cmd", help="external HSM/KMS signing command (stdin message, stdout base64 sig)")
        x.add_argument("--signer-pub", help="public key file of the external signer")

    sk = sub.add_parser("signer-keygen", help="PQC-2: generate the long-term signer (Ed25519 + ML-DSA-65)")
    sk.add_argument("--out", default="signer.json")
    sk.add_argument("--force", action="store_true")
    sk.set_defaults(func=cmd_signer_keygen)

    ck = sub.add_parser("client-keygen", help="PQC-2: generate a client identity for client authentication")
    ck.add_argument("--out", required=True)
    ck.add_argument("--force", action="store_true")
    ck.set_defaults(func=cmd_signer_keygen)

    ca = sub.add_parser("clients-add", help="PQC-2: allow a client public key on the gateway")
    ca.add_argument("--clients", default="clients.json")
    ca.add_argument("--id", required=True)
    ca.add_argument("--pub", required=True, help="the client's .pub.json")
    ca.add_argument("--allow-prefix", action="append")
    ca.set_defaults(func=cmd_clients_add)

    ro = sub.add_parser("ohttp-rotate", help="PQC-2: add a fresh HPKE key and publish a new signed bundle")
    ro.add_argument("--keyring", default="gateway_keys.json")
    ro.add_argument("--out", default="gateway_bundle.bin")
    ro.add_argument("--kem", default="xwing", choices=["xwing", "mlkem768", "mlkem1024", "mlkem1024-p384", "x25519"])
    ro.add_argument("--lifetime", type=int, default=7 * 86400, help="key and bundle lifetime in seconds")
    ro.add_argument("--grace", type=int, default=86400, help="keep expired keys this long")
    signer_args(ro)
    ro.set_defaults(func=cmd_ohttp_rotate)

    os_ = sub.add_parser("ohttp-serve", help="PQC-2: run the OHTTP gateway in front of an upstream service")
    os_.add_argument("--keyring", required=True)
    os_.add_argument("--bundle", required=True)
    os_.add_argument("--upstream", required=True)
    os_.add_argument("--clients", help="client registry JSON (enables client authentication)")
    os_.add_argument("--require-client-auth", action="store_true",
                     help="(default whenever --clients is given; kept for compatibility)")
    os_.add_argument("--allow-unsigned", action="store_true",
                     help="with --clients, also accept anonymous requests (they get only the gateway-wide "
                          "--allow-prefix limits, not the per-client ones)")
    os_.add_argument("--trusted-proxy", action="append", metavar="CIDR",
                     help="reverse proxy whose X-Forwarded-For is believed for rate limits and logs (repeatable)")
    os_.add_argument("--host", default="127.0.0.1",
                     help="listen address (default loopback; 0.0.0.0 to listen on all interfaces)")
    os_.add_argument("--port", type=int, default=9443)
    os_.add_argument("--tls-cert")
    os_.add_argument("--tls-key")
    os_.add_argument("--allow-prefix", action="append")
    os_.add_argument("--allow-method", action="append")
    os_.add_argument("--max-body", type=int, default=10 * 1024 * 1024)
    os_.add_argument("--window", type=int, default=60, help="accepted clock skew / replay window (s)")
    os_.add_argument("--rate", type=float, default=200.0, help="requests/sec per client IP")
    os_.add_argument("--receipts-log", help="write a signed receipt for every request to this JSON Lines file "
                                           "(needs a signer option; see docs/RECEIPTS.md)")
    os_.add_argument("--receipts-fail-open", action="store_true",
                     help="answer normally even if a receipt cannot be written (default: fail closed, 503)")
    os_.add_argument("--receipts-no-fsync", action="store_true", help="do not fsync after each receipt")
    signer_args(os_)
    os_.set_defaults(func=cmd_ohttp_serve)

    oq = sub.add_parser("ohttp-request", help="PQC-2: send one request through the gateway")
    oq.add_argument("--url", required=True)
    oq.add_argument("--fingerprint", required=True, help="pinned signer fingerprint")
    oq.add_argument("--method", default="GET")
    oq.add_argument("--path", required=True)
    oq.add_argument("--data")
    oq.add_argument("--client-id")
    oq.add_argument("--client-key", help="client key file from client-keygen")
    oq.add_argument("--cacert")
    oq.add_argument("--insecure-tls", action="store_true")
    oq.set_defaults(func=cmd_ohttp_request)

    tc = sub.add_parser("tls-check", help="check that a TLS endpoint negotiates hybrid PQ key exchange")
    tc.add_argument("target", help="host:port")
    tc.add_argument("--openssl", default="openssl", help="openssl binary (3.5+ needed for X25519MLKEM768)")
    tc.set_defaults(func=cmd_tls_check)

    i = sub.add_parser("info", help="show effective mode/parameters and the size table")
    i.set_defaults(func=cmd_info)

    # Differentiators (prototypes, see docs/DIFFERENTIATORS.md)
    from .edge_cli import add_cli as edge_cli
    from .exposure_cli import add_cli as exposure_cli
    from .fleet_cli import add_cli as fleet_cli
    from .receipts_cli import add_cli as receipts_cli

    exposure_cli(sub)
    edge_cli(sub)
    fleet_cli(sub)
    receipts_cli(sub)

    a = p.parse_args(argv)
    a.func(a)


if __name__ == "__main__":
    main()
