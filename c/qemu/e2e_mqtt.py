"""
End to end: pqchannel-c on an emulated Cortex-M4/M3 (QEMU) -> UART -> serial/MQTT bridge -> Mosquitto ->
Python SessionServer from this repository (unmodified, imported read-only). A spy subscribed to '#' plays
the broker operator and must see no plaintext.

    python3 -I c/qemu/e2e_mqtt.py --repo . --machine mps2-an386 --elf c/qemu/build/m4/device.elf [--bad-psk]

Roles (separate processes): mosquitto (broker), `server` (this file, --role server), QEMU (device firmware),
bridge (this file, main process: the device's "modem"/gateway, which only moves opaque bytes).
"""
# SPDX-License-Identifier: Apache-2.0
import argparse, json, os, queue, socket, subprocess, sys, threading, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEVICE_ID = b"meter-0042"
SECRETS = [b"kwh", b"open-valve", b"interval"]


def mqtt_client(name, port, inbox=None, subs=()):
    import paho.mqtt.client as mqtt
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"{name}-{time.time_ns()}")
    if inbox is not None:
        c.on_message = lambda _c, _u, m: inbox.put((m.topic, bytes(m.payload)))
    ev = threading.Event()
    c.on_connect = lambda *a: ev.set()
    c.connect("127.0.0.1", port)
    c.loop_start()
    assert ev.wait(10), f"{name}: no broker"
    for s in subs:
        c.subscribe(s, qos=1)
    time.sleep(0.3)
    return c


def role_server(args):
    sys.path.insert(0, str(Path(args.repo) / "src"))
    from pqchannel import kem, session
    from pqchannel.errors import PQCError, ReplayError
    keys = kem.generate_keypair()
    psk = os.urandom(32)
    # "factory provisioning": the device gets the server public key (pqchannel format) and its PSK
    Path(args.prov).write_text(json.dumps({"server_pk": keys.public_key.hex(), "psk": psk.hex(),
                                           "device_id": DEVICE_ID.hex()}))
    srv = session.SessionServer(keys.private_key, device_psks={DEVICE_ID: psk})
    inbox = queue.Queue()
    c = mqtt_client("server", args.port, inbox, ["dev/+/hello", "dev/+/up"])
    print("[server] SessionServer ready (X-Wing, PSK device auth)", flush=True)
    s, n_up, ok = None, 0, True
    deadline = time.time() + args.timeout
    while time.time() < deadline:
        try:
            topic, payload = inbox.get(timeout=1)
        except queue.Empty:
            continue
        if topic.endswith("/hello"):
            try:
                s = srv.accept(payload)
            except PQCError as e:
                print(f"[server] hello REJECTED: {type(e).__name__}: {e}", flush=True)
                print("[server] RESULT " + ("PASS (impostor rejected)" if args.expect_reject else "FAIL"), flush=True)
                return 0 if args.expect_reject else 1
            print(f"[server] hello accepted: {len(payload)} B, device={s.device_id.decode()}, "
                  f"authenticated={s.authenticated}", flush=True)
        elif topic.endswith("/up"):
            if s is None:
                continue
            try:
                _, pt = srv.open(payload, aad=topic.encode())
            except PQCError as e:
                print(f"[server] rejected up message: {e}", flush=True); ok = False; continue
            n_up += 1
            print(f"[server] up #{n_up} decrypted: {pt.decode()}  ({len(payload)} B on the wire)", flush=True)
            if n_up == 3:
                down = f"dev/{DEVICE_ID.decode()}/down"
                cmd = json.dumps({"interval": 60, "action": "open-valve"}).encode()
                c.publish(down, s.seal(cmd, aad=down.encode()), qos=1)
                print(f"[server] command sent: {cmd.decode()}", flush=True)
            if n_up == 4:
                print("[server] RESULT " + ("PASS" if ok and s.authenticated else "FAIL"), flush=True)
                return 0 if ok else 1
    print("[server] RESULT FAIL (timeout)", flush=True)
    return 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", default="orchestrate")
    ap.add_argument("--repo", default="..")
    ap.add_argument("--elf", default=str(ROOT / "build/m4/device.elf"))
    ap.add_argument("--machine", default="mps2-an386", help="mps2-an386 (Cortex-M4) or mps2-an385 (Cortex-M3)")
    ap.add_argument("--port", type=int, default=18831)
    ap.add_argument("--uart-port", type=int, default=15555)
    ap.add_argument("--prov", default="/tmp/emu_prov.json")
    ap.add_argument("--timeout", type=float, default=60)
    ap.add_argument("--bad-psk", action="store_true", help="provision the device with a wrong PSK (impostor test)")
    ap.add_argument("--expect-reject", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.role == "server":
        return role_server(args)

    procs = []
    try:
        procs.append(subprocess.Popen(["mosquitto", "-p", str(args.port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(0.5)
        spy_box = queue.Queue()
        spy = mqtt_client("spy", args.port, spy_box, ["#"])
        Path(args.prov).unlink(missing_ok=True)
        server = subprocess.Popen([sys.executable, "-I", __file__, "--role", "server", "--repo", args.repo,
                                   "--port", str(args.port), "--prov", args.prov]
                                  + (["--expect-reject"] if args.bad_psk else []))
        procs.append(server)
        while not Path(args.prov).exists():
            time.sleep(0.1)
        time.sleep(0.5)
        prov = json.loads(Path(args.prov).read_text())
        if args.bad_psk:
            prov["psk"] = os.urandom(32).hex()
            print("[bridge] impostor test: device provisioned with a WRONG PSK")
        qemu = subprocess.Popen(["qemu-system-arm", "-M", args.machine, "-nographic", "-monitor", "none",
                                 "-semihosting-config", "enable=on,target=native", "-kernel", args.elf,
                                 "-serial", f"tcp:127.0.0.1:{args.uart_port},server=on,wait=on"])
        procs.append(qemu)
        for _ in range(100):
            try:
                uart = socket.create_connection(("127.0.0.1", args.uart_port)); break
            except OSError:
                time.sleep(0.1)
        f = uart.makefile("rwb", buffering=0)
        dev_box = queue.Queue()
        did = DEVICE_ID.decode()
        bridge = mqtt_client("bridge", args.port, dev_box, [f"dev/{did}/down"])
        for l in (f"PK {prov['server_pk']}", f"ID {prov['device_id']}", f"PSK {prov['psk']}",
                  f"T {int(time.time())}", f"RND {os.urandom(256).hex()}", "GO"):
            f.write(l.encode() + b"\n")
        print("[bridge] provisioned the device over UART (server public key, device id, PSK, time, entropy)")
        n_up, down_sent = 0, 0
        while True:
            line = f.readline().decode().strip()
            if not line:
                break
            tag, _, rest = line.partition(" ")
            if tag == "HELLO":
                bridge.publish(f"dev/{did}/hello", bytes.fromhex(rest), qos=1)
            elif tag == "UP":
                bridge.publish(f"dev/{did}/up", bytes.fromhex(rest), qos=1)
                n_up += 1
                if n_up == 3 and args.bad_psk:
                    break
                if n_up == 3:  # wait for the command, deliver it, then replay it (QoS-1 redelivery / attacker)
                    _, cmd = dev_box.get(timeout=20)
                    f.write(b"DOWN " + cmd.hex().encode() + b"\n")
                    f.write(b"DOWN " + cmd.hex().encode() + b"\n")
            elif tag == "LOG":
                print(f"[bridge] device says: {rest}")
            elif tag == "BYE":
                break
        rc = server.wait(timeout=30)
        time.sleep(0.5)
        seen = []
        while not spy_box.empty():
            seen.append(spy_box.get())
        leaked = [s for _, p in seen for s in SECRETS if s in p]
        print(f"[spy] broker saw {len(seen)} messages on {sorted({t for t, _ in seen})}; plaintext leaked: {leaked or 'none'}")
        ok = rc == 0 and not leaked
        print(f"E2E RESULT ({args.machine}{', impostor' if args.bad_psk else ''})", "PASS" if ok else "FAIL")
        return 0 if ok else 1
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()


if __name__ == "__main__":
    sys.exit(main())
