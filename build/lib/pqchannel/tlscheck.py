"""
`pqchannel tls-check host:port` - does this endpoint support hybrid post-quantum TLS?

Offers ONLY the X25519MLKEM768 group (RFC 10024 / IANA 0x11EC). If the handshake succeeds, the server
negotiated hybrid PQ key exchange; if it fails, the server (or a box in the middle) is classical-only
and that hop is exposed to harvest-now-decrypt-later. Needs an `openssl` binary >= 3.5.
"""
from __future__ import annotations

import re
import subprocess

GROUP = "X25519MLKEM768"


def openssl_version(openssl: str = "openssl") -> tuple[int, int]:
    out = subprocess.run([openssl, "version"], capture_output=True, text=True, timeout=10).stdout
    m = re.search(r"OpenSSL (\d+)\.(\d+)", out)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def check(target: str, openssl: str = "openssl", timeout: float = 15.0) -> bool:
    if ":" not in target:
        target += ":443"
    try:
        ver = openssl_version(openssl)
    except (OSError, subprocess.SubprocessError):
        print(f"cannot run {openssl!r}; install OpenSSL 3.5+ or pass --openssl")
        return False
    if ver < (3, 5):
        print(f"OpenSSL {ver[0]}.{ver[1]} is too old to offer {GROUP}; use 3.5+ (e.g. the openssl:3.5 container)")
        return False
    host = target.rsplit(":", 1)[0]
    try:
        p = subprocess.run([openssl, "s_client", "-connect", target, "-servername", host, "-groups", GROUP,
                            "-tls1_3", "-brief"], input="", capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        print(f"{target}: timeout")
        return False
    out = p.stdout + p.stderr
    ok = p.returncode == 0 and ("CONNECTION ESTABLISHED" in out or "Protocol version: TLSv1.3" in out)
    if ok:
        print(f"{target}: OK - negotiated hybrid post-quantum key exchange ({GROUP})")
    else:
        print(f"{target}: NOT PQ - handshake with only {GROUP} offered failed (classical-only server or middlebox)")
    return ok
