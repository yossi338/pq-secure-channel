"""CLI for the edge box: ``pqchannel edge keygen | device-keygen | wrap | unwrap``.

Wired into ``pqchannel`` by ``cli.py`` via :func:`add_cli`.
"""
from __future__ import annotations

import argparse
import sys


def _limits(a):
    from .edge import EdgeLimits

    return EdgeLimits(max_connections=a.max_connections, connect_timeout=a.connect_timeout,
                      idle_timeout=a.idle_timeout if a.idle_timeout > 0 else None)


def _run(server, listen: str, banner: str) -> None:
    import asyncio
    import logging

    from .edge import parse_hostport

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    host, port = parse_hostport(listen)

    async def main():
        h, p = await server.start(host, port)
        print(f"{banner} listening on {h}:{p}", flush=True)
        await server.serve_forever()

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass


def cmd_keygen(a):
    from .edge import save_server_key
    from .errors import ConfigurationError

    try:
        priv, pub, fp = save_server_key(a.out, overwrite=a.force)
    except ConfigurationError as exc:
        sys.exit(f"error: {exc} (use --force to replace it; every wrap box must then get the new public key)")
    print(f"private key (unwrap only, mode 0600): {priv}")
    print(f"public key  (copy to every wrap box): {pub}")
    print(f"fingerprint                         : {fp}")


def cmd_device_keygen(a):
    import base64
    import json
    from pathlib import Path

    from .errors import ConfigurationError
    from .signers import LocalSigner

    if a.add_to and not a.device_id:
        sys.exit("error: --add-to needs --device-id")
    signer = LocalSigner.generate()
    try:
        priv, pub = signer.save(a.out, overwrite=a.force)
    except ConfigurationError as exc:
        sys.exit(f"error: {exc} (use --force to replace it)")
    b64 = base64.b64encode(signer.public_key).decode()
    print(f"device private key (wrap box only, mode 0600): {priv}")
    print(f"device public key: {pub}")
    if a.add_to:
        path = Path(a.add_to)
        d = json.loads(path.read_text()) if path.exists() else {}
        table = d.setdefault("devices", {}) if "devices" in d else d
        table[a.device_id] = b64
        path.write_text(json.dumps(d, indent=2))
        print(f"added {a.device_id!r} to {path}")
    else:
        print('add to unwrap\'s devices.json: {"<device-id>": "' + b64 + '"}')


def cmd_wrap(a):
    from .edge import EdgeWrap, load_device_key, load_server_public, parse_hostport
    from .errors import PQCError

    try:
        signing_key = load_device_key(a.device_key) if a.device_key else None
        server = EdgeWrap(load_server_public(a.server_pub), parse_hostport(a.server),
                          device_id=a.device_id.encode(), signing_key=signing_key,
                          timestamp=not a.no_clock, limits=_limits(a))
    except PQCError as exc:
        sys.exit(f"error: {exc}")
    _run(server, a.listen, f"edge wrap -> {a.server}")


def cmd_unwrap(a):
    from .edge import EdgeUnwrap, load_devices, load_server_private, parse_hostport
    from .errors import PQCError

    if not a.devices and not a.allow_unauthenticated_devices:
        sys.exit("error: --devices devices.json is required (device authentication); pass "
                 "--allow-unauthenticated-devices to let anyone with the public key reach the upstream")
    if not a.devices:
        print("WARNING: --allow-unauthenticated-devices: any client holding the server PUBLIC key can "
              f"reach upstream {a.upstream}. Use --devices in production.", file=sys.stderr)
    if a.allow_no_clock and not a.replay_cache:
        print("WARNING: --allow-no-clock without --replay-cache: recorded connections can be replayed "
              "to the upstream after an unwrap restart.", file=sys.stderr)
    try:
        server = EdgeUnwrap(load_server_private(a.key), parse_hostport(a.upstream),
                            device_keys=load_devices(a.devices) if a.devices else None,
                            allow_no_clock=a.allow_no_clock, limits=_limits(a),
                            allow_unauthenticated_devices=a.allow_unauthenticated_devices,
                            replay_cache=a.replay_cache)
    except PQCError as exc:
        sys.exit(f"error: {exc}")
    _run(server, a.listen, f"edge unwrap -> upstream {a.upstream}")


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--max-connections", type=int, default=256, help="concurrent tunnelled connections")
    p.add_argument("--connect-timeout", type=float, default=10.0, help="seconds")
    p.add_argument("--idle-timeout", type=float, default=300.0, help="seconds without traffic (0 = off)")


def add_cli(sub) -> None:
    e = sub.add_parser("edge", help="edge box: PQ tunnel for legacy TCP devices (wrap / unwrap)")
    es = e.add_subparsers(dest="edge_cmd", required=True)

    k = es.add_parser("keygen", help="generate the unwrap server KEM key pair")
    k.add_argument("--out", default="edge_server.json")
    k.add_argument("--force", action="store_true", help="overwrite an existing key")
    k.set_defaults(func=cmd_keygen)

    d = es.add_parser("device-keygen", help="generate a device signing key (optional device authentication)")
    d.add_argument("--out", default="edge_device.json")
    d.add_argument("--device-id", help="device id (with --add-to)")
    d.add_argument("--add-to", metavar="DEVICES_JSON", help="add the public key to this devices.json")
    d.add_argument("--force", action="store_true", help="overwrite an existing key")
    d.set_defaults(func=cmd_device_keygen)

    w = es.add_parser("wrap", help="listen for the legacy device's plain TCP and tunnel it to unwrap")
    w.add_argument("--listen", default="127.0.0.1:1883", help="host:port for the device")
    w.add_argument("--server", required=True, help="unwrap host:port")
    w.add_argument("--server-pub", required=True, help="unwrap public key file (edge_server.pub.json)")
    w.add_argument("--device-id", default="", help="device id sent in the hello")
    w.add_argument("--device-key", help="device private signing key file (device-keygen)")
    w.add_argument("--no-clock", action="store_true", help="box has no reliable clock: send no timestamp")
    _common(w)
    w.set_defaults(func=cmd_wrap)

    u = es.add_parser("unwrap", help="accept tunnels and forward plaintext to a fixed upstream")
    u.add_argument("--listen", default="0.0.0.0:7443", help="host:port for wrap boxes")
    u.add_argument("--key", required=True, help="server private key file (edge_server.json)")
    u.add_argument("--upstream", required=True, help="fixed upstream host:port")
    u.add_argument("--devices", help="devices.json (device_id -> base64 public key): require signed hellos "
                   "(required unless --allow-unauthenticated-devices)")
    u.add_argument("--allow-unauthenticated-devices", action="store_true",
                   help="run without --devices: anyone with the server public key reaches the upstream")
    u.add_argument("--allow-no-clock", action="store_true", help="accept hellos without timestamp (weaker)")
    u.add_argument("--replay-cache", metavar="FILE",
                   help="persist accepted session ids so replays are rejected across restarts")
    _common(u)
    u.set_defaults(func=cmd_unwrap)
