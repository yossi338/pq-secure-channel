"""
Post-quantum end-to-end encryption for IoT over MQTT: the broker sees only ciphertext.

    pip install -e ".[mqtt-demo]"
    python -m demo.iot.mqtt_demo                         # starts its own local broker (amqtt)
    python -m demo.iot.mqtt_demo --broker 127.0.0.1:1883 # or use your own (e.g. Mosquitto)

Cast:
  device   a smart meter. Holds the server's public KEM key and its own 32-byte secret (PSK), both
           provisioned at the factory. Publishes a hello, then readings on dev/<id>/up; listens on dev/<id>/down.
  server   the backend. Accepts hellos from known devices, decrypts readings, sends commands.
  broker   an ordinary MQTT broker. A "spy" subscribed to '#' plays whoever operates or breaches
           it (a cloud IoT service, an insider, an attacker holding the broker's TLS key).

The spy then tries what such an attacker would: read, replay a reading, alter a command,
impersonate the device. Every attempt is shown and checked.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import json
import logging
import queue
import sys
import threading
import time

import paho.mqtt.client as mqtt

from pqchannel import kem, session
from pqchannel.errors import PQCError

DEVICE_ID = "meter-0042"
SECRETS = [b"kwh", b"12.7", b"customer", b"Dana Levi", b"interval", b"open-valve"]
GREEN, RED, DIM, END = "\033[32m", "\033[31m", "\033[2m", "\033[0m"


def ok(cond: bool, what: str, detail: str = "") -> bool:
    print(f"  {GREEN + 'PASS' if cond else RED + 'FAIL'}{END}  {what:<48} {DIM}{detail}{END}")
    return cond


def start_local_broker(port: int) -> None:
    from amqtt.broker import Broker  # noqa: PLC0415 - only needed without --broker

    logging.getLogger("amqtt").setLevel(logging.ERROR)
    cfg = {"listeners": {"default": {"type": "tcp", "bind": f"127.0.0.1:{port}"}},
           "auth": {"allow-anonymous": True, "plugins": ["auth_anonymous"]}, "topic-check": {"enabled": False}}
    loop = asyncio.new_event_loop()
    ready = threading.Event()

    def run() -> None:
        asyncio.set_event_loop(loop)
        broker = Broker(cfg, loop=loop)
        loop.run_until_complete(broker.start())
        ready.set()
        loop.run_forever()

    threading.Thread(target=run, daemon=True).start()
    if not ready.wait(10):
        sys.exit("could not start the local MQTT broker")


def client(name: str, host: str, port: int, inbox: queue.Queue | None = None, subscribe=()) -> mqtt.Client:
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"{name}-{time.time_ns()}")
    if inbox is not None:
        c.on_message = lambda _c, _u, m: inbox.put((m.topic, bytes(m.payload)))
    connected = threading.Event()
    c.on_connect = lambda *_a: connected.set()
    c.connect(host, port)
    c.loop_start()
    if not connected.wait(10):
        sys.exit(f"{name}: could not connect to the broker at {host}:{port}")
    for t in subscribe:
        c.subscribe(t, qos=1)
    time.sleep(0.3)
    return c


def get(inbox: queue.Queue, topic_suffix: str, timeout: float = 5) -> bytes:
    end = time.time() + timeout
    while time.time() < end:
        try:
            topic, payload = inbox.get(timeout=max(0.01, end - time.time()))
        except queue.Empty:
            break
        if topic.endswith(topic_suffix):
            return payload
    raise TimeoutError(f"nothing on *{topic_suffix}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--broker", help="host:port of an existing MQTT broker (default: start a local one)")
    ap.add_argument("--forward-secrecy", action="store_true",
                    help="start the session with the forward-secret handshake (one round trip, server sends an ack)")
    args = ap.parse_args()
    if args.broker:
        host, port = args.broker.rsplit(":", 1)[0], int(args.broker.rsplit(":", 1)[1])
    else:
        host, port = "127.0.0.1", 18830
        start_local_broker(port)

    # ---- provisioning (factory / onboarding) --------------------------------------------------
    server_keys = kem.generate_keypair()            # private key stays on the server (HSM / KMS)
    device_psk = os.urandom(32)                     # burned into the device; server keeps a copy (KMS / DB)
    known_devices = {DEVICE_ID.encode(): device_psk}
    up, down, hello_t = f"dev/{DEVICE_ID}/up", f"dev/{DEVICE_ID}/down", f"dev/{DEVICE_ID}/hello"

    spy_inbox, srv_inbox, dev_inbox = queue.Queue(), queue.Queue(), queue.Queue()
    spy = client("spy", host, port, spy_inbox, ["#"])
    srv_mqtt = client("server", host, port, srv_inbox, ["dev/+/hello", "dev/+/up"])
    dev_mqtt = client("device", host, port, dev_inbox, [down])
    server = session.SessionServer(server_keys.private_key, device_psks=known_devices)

    print(f"\nPQ end-to-end over MQTT  (broker {host}:{port}, KEM X-Wing = ML-KEM-768 + X25519, "
          f"device auth = per-device PSK, HPKE mode_psk)\n")
    results = []

    # ---- 1. device starts a session --------------------------------------------------------------
    if args.forward_secrecy:
        hs, hello = session.DeviceHandshake.start(server_keys.public_key, DEVICE_ID.encode(), psk=device_psk)
        dev_mqtt.publish(hello_t, hello, qos=1)
        s = server.accept(get(srv_inbox, "/hello"))
        srv_mqtt.publish(down, s.ack, qos=1)                     # the server's answer to the ephemeral key
        dev = hs.finish(get(dev_inbox, "/down"))
        results.append(ok(s.authenticated and s.device_id == DEVICE_ID.encode() and s.forward_secret,
                          "1. device authenticated, forward-secret session established",
                          f"hello = {len(hello)} B, ack = {len(s.ack)} B, once per session"))
    else:
        dev, hello = session.DeviceSession.connect(server_keys.public_key, DEVICE_ID.encode(), psk=device_psk)
        dev_mqtt.publish(hello_t, hello, qos=1)
        s = server.accept(get(srv_inbox, "/hello"))
        results.append(ok(s.authenticated and s.device_id == DEVICE_ID.encode(),
                          "1. device authenticated, session established", f"hello = {len(hello)} B, once per session"))

    # ---- 2. readings up, command down ------------------------------------------------------------
    readings = [{"customer": "Dana Levi", "kwh": 12.7, "seq": i} for i in range(3)]
    sent = []
    for r in readings:
        m = dev.seal(json.dumps(r).encode(), aad=up.encode())
        sent.append(m)
        dev_mqtt.publish(up, m, qos=1)
    got = [json.loads(server.open(get(srv_inbox, "/up"), aad=up.encode())[1]) for _ in readings]
    payload_len = len(json.dumps(readings[0]).encode())
    results.append(ok(got == readings, "2. server decrypted 3 readings",
                      f"{payload_len} B reading -> {len(sent[0])} B on the wire (+{session.MESSAGE_OVERHEAD} B)"))

    cmd = json.dumps({"interval": 60, "action": "open-valve"}).encode()
    srv_mqtt.publish(down, s.seal(cmd, aad=down.encode()), qos=1)
    captured_cmd = get(dev_inbox, "/down")
    results.append(ok(dev.open(captured_cmd, aad=down.encode()) == cmd, "3. device decrypted the command"))

    # ---- 3. what the broker saw ------------------------------------------------------------------
    time.sleep(0.5)
    seen = []
    while not spy_inbox.empty():
        seen.append(spy_inbox.get())
    leaked = [x for _, p in seen for x in SECRETS if x in p]
    print(f"\n  The broker (spy on '#') saw {len(seen)} messages, e.g.:")
    for t, p in seen[1:3]:
        print(f"    {t:<22} {p[:32].hex()}...  ({len(p)} B)")
    results.append(ok(not leaked and len(seen) >= 5, "4. broker saw only ciphertext",
                      "no reading, name or command visible" if not leaked else f"LEAKED {leaked}"))

    # ---- 4. the spy attacks ----------------------------------------------------------------------
    print()
    spy.publish(up, sent[1], qos=1)                                   # replay a captured reading
    try:
        server.open(get(srv_inbox, "/up"), aad=up.encode())
        results.append(ok(False, "5. replayed reading rejected"))
    except PQCError as e:
        results.append(ok(True, "5. replayed reading rejected", type(e).__name__))

    # the broker alters a new command in transit (here: the server's next command, changed by one bit)
    altered = bytearray(s.seal(json.dumps({"interval": 60, "action": "close-valve"}).encode(), aad=down.encode()))
    altered[-20] ^= 0x01
    spy.publish(down, bytes(altered), qos=1)
    try:
        dev.open(get(dev_inbox, "/down"), aad=down.encode())
        results.append(ok(False, "6. altered command rejected by the device"))
    except PQCError as e:
        results.append(ok(True, "6. altered command rejected by the device", type(e).__name__))

    # impersonate the device (the spy knows the server's public key and the device id, not its PSK)
    _, fake_hello = session.DeviceSession.connect(server_keys.public_key, DEVICE_ID.encode(), psk=os.urandom(32))
    spy.publish(hello_t, fake_hello, qos=1)
    try:
        server.accept(get(srv_inbox, "/hello"))
        results.append(ok(False, "7. fake device rejected"))
    except PQCError as e:
        results.append(ok(True, "7. fake device rejected", type(e).__name__))

    spy.publish(hello_t, hello, qos=1)                                # replay the real hello
    try:
        server.accept(get(srv_inbox, "/hello"))
        results.append(ok(False, "8. replayed hello rejected"))
    except PQCError as e:
        results.append(ok(True, "8. replayed hello rejected", type(e).__name__))

    for c in (spy, srv_mqtt, dev_mqtt):
        c.loop_stop()
        c.disconnect()
    print(f"\n{'ALL PASSED' if all(results) else 'SOME CHECKS FAILED'} ({sum(results)}/{len(results)})")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
