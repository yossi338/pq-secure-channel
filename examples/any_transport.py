"""
pqchannel is not only for the web.

The core (kem / sign / envelope) turns any message into post-quantum, end-to-end protected bytes.
You carry those bytes over whatever you already have: a mobile app's WebSocket, MQTT for IoT, gRPC,
a message queue (Kafka, RabbitMQ, SQS), push notifications, Bluetooth, files or e-mail attachments.
TLS (if any) is only the outer layer; terminating or breaking it reveals nothing.

This example uses a plain socket pair (no HTTP at all) between a "device" and a "backend":

1. The backend has a long-term signing key; the device knows (pins) its public key.
2. The backend publishes a KEM public key, signed with that signing key.
3. The device checks the signature, then seals each message to the backend's KEM key.
   The associated data (aad) binds the channel name and a message counter, so a reordered or
   replayed message fails to open.
4. The backend answers by sealing to the device's own KEM key.

Envelopes are one-shot HPKE (RFC 9180) messages with X-Wing (ML-KEM-768 + X25519) by default.
For a long-lived request/response channel over HTTP, use PQC-2 (OHTTPClient + the gateway) instead.

Run:  python examples/any_transport.py
"""
from __future__ import annotations

import json
import socket
import struct
import threading

from pqchannel import envelope, kem, sign
from pqchannel.errors import PQCError


# --- minimal framing over any byte stream ---------------------------------------------------------
def send_frame(sock: socket.socket, data: bytes) -> None:
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_frame(sock: socket.socket) -> bytes:
    def exact(n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("peer closed")
            buf += chunk
        return buf
    (n,) = struct.unpack(">I", exact(4))
    return exact(n)


def aad(direction: str, counter: int) -> bytes:
    return f"demo-channel/v1|{direction}|{counter}".encode()


# --- backend --------------------------------------------------------------------------------------
def backend(sock: socket.socket, identity) -> None:
    kem_keys = kem.generate_keypair()
    send_frame(sock, kem_keys.public_key)
    send_frame(sock, sign.sign(identity.private_key, kem_keys.public_key, context=b"demo-channel/kem-key"))

    device_pub = recv_frame(sock)
    for counter in range(2):
        msg = envelope.open(kem_keys.private_key, recv_frame(sock), aad=aad("up", counter))
        print(f"  backend got: {msg.decode()}")
        reply = json.dumps({"ok": True, "echo": json.loads(msg)["reading"]}).encode()
        send_frame(sock, envelope.seal(device_pub, reply, aad=aad("down", counter)))


# --- device ---------------------------------------------------------------------------------------
def device(sock: socket.socket, pinned_backend_signing_key: bytes) -> list[bytes]:
    backend_kem_pub = recv_frame(sock)
    signature = recv_frame(sock)
    # Raises if the key was swapped by anyone in the middle (TLS broken, rogue proxy, ...)
    sign.verify(pinned_backend_signing_key, backend_kem_pub, signature, context=b"demo-channel/kem-key")

    my_keys = kem.generate_keypair()
    send_frame(sock, my_keys.public_key)
    sent = []
    for counter, reading in enumerate((21.5, 22.0)):
        sealed = envelope.seal(backend_kem_pub, json.dumps({"sensor": "t-1", "reading": reading}).encode(),
                               aad=aad("up", counter))
        sent.append(sealed)
        send_frame(sock, sealed)
        reply = envelope.open(my_keys.private_key, recv_frame(sock), aad=aad("down", counter))
        print(f"  device got:  {reply.decode()}")
    return sent


def main() -> None:
    identity = sign.generate_keypair()           # backend's long-term identity (keep in an HSM / KMS)
    pinned = identity.public_key                 # shipped inside the app / firmware

    a, b = socket.socketpair()
    t = threading.Thread(target=backend, args=(b, identity))
    t.start()
    sent = device(a, pinned)
    t.join()
    a.close(); b.close()

    # On the wire there is only ciphertext:
    assert all(b"reading" not in s and b"t-1" not in s for s in sent)
    print("  on the wire: ciphertext only (no plaintext found)")

    # A replayed or reordered message does not open (counter is bound in the aad):
    kp = kem.generate_keypair()
    first = envelope.seal(kp.public_key, b"msg", aad=aad("up", 0))
    try:
        envelope.open(kp.private_key, first, aad=aad("up", 1))
        raise SystemExit("replay was accepted")
    except PQCError:
        print("  replayed message: rejected")
    print("OK")


if __name__ == "__main__":
    main()
