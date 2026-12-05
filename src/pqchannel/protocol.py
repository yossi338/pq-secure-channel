"""
PQC-1 handshake and session state machines (transport independent).

Handshake (1 round trip, carried inside ordinary HTTPS):

    Client                                            Server
    ClientHello  {v, suite, client_random,
                  x25519, mlkem768_ek}      -------->
                                                      encapsulate to mlkem768_ek,
                                                      X25519 with fresh key,
                                                      sign transcript (Ed25519 + ML-DSA-65)
                                            <-------- ServerHello {v, suite, server_random,
                                                       session_id, x25519, mlkem768_ct,
                                                       identity, signature}
    verify pinned fingerprint + signature,
    decapsulate, derive keys
    [encrypted records] <==============================> [encrypted records]

The TLS layer underneath is treated as UNTRUSTED: everything that matters is
authenticated by the pinned server identity and protected by keys that only
the two endpoints know.
"""
from __future__ import annotations

import hmac
import threading
import time
from dataclasses import dataclass, field

from .crypto import (
    CIPHER_SUITE,
    PROTOCOL_VERSION,
    SIGNATURE_CONTEXT,
    ClientKeyShare,
    HandshakeError,
    IdentityKey,
    IdentityPublicKey,
    PQCError,
    RecordCipher,
    ReplayError,
    b64d,
    b64e,
    derive_traffic_keys,
    random_bytes,
    server_key_share,
    transcript_hash,
)


def _normalize_fp(fp: str) -> str:
    return fp.replace(":", "").replace(" ", "").strip().lower()


@dataclass
class Session:
    """An established secure session (one per client connection)."""

    session_id: str
    send: RecordCipher
    recv: RecordCipher
    peer_fingerprint: str
    created_at: float = field(default_factory=time.time)
    last_used: float = field(default_factory=time.time)
    next_send_seq: int = 1
    last_recv_seq: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    # Client side: each request gets the next sequence number.
    def seal_next(self, plaintext: bytes) -> tuple[int, bytes]:
        with self._lock:
            seq = self.next_send_seq
            self.next_send_seq += 1
            self.last_used = time.time()
        return seq, self.send.seal(seq, plaintext)

    # Server side: a response re-uses the request's sequence number in its own direction.
    def seal_with_seq(self, seq: int, plaintext: bytes) -> bytes:
        return self.send.seal(seq, plaintext)

    def open_in_order(self, seq: int, ciphertext: bytes) -> bytes:
        """Decrypt a record and enforce strictly increasing sequence numbers."""
        with self._lock:
            if seq <= self.last_recv_seq:
                raise ReplayError(f"replayed/out-of-order record (seq={seq}, last={self.last_recv_seq})")
            plaintext = self.recv.open(seq, ciphertext)  # raises IntegrityError
            self.last_recv_seq = seq
            self.last_used = time.time()
        return plaintext

    def open_exact(self, seq: int, ciphertext: bytes) -> bytes:
        """Client side: a response must carry exactly the request's sequence number."""
        return self.recv.open(seq, ciphertext)


# --------------------------------------------------------------------------- #
# Client
# --------------------------------------------------------------------------- #
class ClientHandshake:
    def __init__(self, pinned_fingerprint: str):
        if not pinned_fingerprint:
            raise ValueError("a pinned server fingerprint is required")
        self.pinned_fingerprint = _normalize_fp(pinned_fingerprint)
        self._share = ClientKeyShare()
        self._hello: dict | None = None

    def client_hello(self) -> dict:
        self._hello = {
            "v": PROTOCOL_VERSION,
            "suite": CIPHER_SUITE,
            "client_random": b64e(random_bytes(32)),
            "x25519": b64e(self._share.x25519_public),
            "mlkem768_ek": b64e(self._share.mlkem_encapsulation_key),
        }
        return self._hello

    def process_server_hello(self, sh: dict) -> Session:
        if self._hello is None:
            raise HandshakeError("client_hello() must be called first")
        try:
            if sh.get("v") != PROTOCOL_VERSION or sh.get("suite") != CIPHER_SUITE:
                raise HandshakeError("protocol version / cipher suite mismatch")
            identity = IdentityPublicKey.from_dict(sh["identity"])

            # 1. Is this really OUR server? (defeats MITM even if TLS is broken)
            actual_fp = identity.fingerprint()
            if not hmac.compare_digest(actual_fp, self.pinned_fingerprint):
                raise HandshakeError(
                    "SERVER IDENTITY MISMATCH - possible man-in-the-middle! "
                    f"expected {self.pinned_fingerprint[:16]}..., got {actual_fp[:16]}..."
                )

            # 2. Did the server sign exactly this handshake?
            core = {k: v for k, v in sh.items() if k != "signature"}
            th = transcript_hash(self._hello, core)
            identity.verify(b64d(sh["signature"]), SIGNATURE_CONTEXT + th)

            # 3. Hybrid key agreement.
            ss_ml, ss_x = self._share.finish(b64d(sh["x25519"]), b64d(sh["mlkem768_ct"]))
            keys = derive_traffic_keys(ss_ml, ss_x, th)
            sid = str(sh["session_id"])
        except HandshakeError:
            raise
        except (KeyError, TypeError, PQCError) as exc:
            raise HandshakeError(f"malformed ServerHello: {exc}") from exc

        return Session(
            session_id=sid,
            send=RecordCipher(keys.client_to_server, sid, "c2s"),
            recv=RecordCipher(keys.server_to_client, sid, "s2c"),
            peer_fingerprint=actual_fp,
        )


# --------------------------------------------------------------------------- #
# Server
# --------------------------------------------------------------------------- #
def server_respond(identity: IdentityKey, ch: dict) -> tuple[dict, Session]:
    """Process a ClientHello, return (ServerHello, Session)."""
    try:
        if ch.get("v") != PROTOCOL_VERSION:
            raise HandshakeError(f"unsupported protocol version {ch.get('v')!r}")
        if ch.get("suite") != CIPHER_SUITE:
            raise HandshakeError(f"unsupported cipher suite {ch.get('suite')!r}")
        if len(b64d(ch["client_random"])) != 32:
            raise HandshakeError("client_random must be 32 bytes")
        srv_x, ct, ss_ml, ss_x = server_key_share(b64d(ch["x25519"]), b64d(ch["mlkem768_ek"]))
    except HandshakeError:
        raise
    except (KeyError, TypeError, AttributeError, PQCError) as exc:
        raise HandshakeError(f"malformed ClientHello: {exc}") from exc

    sid = random_bytes(16).hex()
    core = {
        "v": PROTOCOL_VERSION,
        "suite": CIPHER_SUITE,
        "server_random": b64e(random_bytes(32)),
        "session_id": sid,
        "x25519": b64e(srv_x),
        "mlkem768_ct": b64e(ct),
        "identity": identity.public().to_dict(),
    }
    th = transcript_hash(ch, core)
    sh = dict(core, signature=b64e(identity.sign(SIGNATURE_CONTEXT + th)))
    keys = derive_traffic_keys(ss_ml, ss_x, th)
    session = Session(
        session_id=sid,
        send=RecordCipher(keys.server_to_client, sid, "s2c"),
        recv=RecordCipher(keys.client_to_server, sid, "c2s"),
        peer_fingerprint="(anonymous client)",
    )
    return sh, session
