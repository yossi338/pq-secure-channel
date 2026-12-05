"""
`pqchannel tls-check host:port` - does this endpoint support hybrid post-quantum TLS?

Offers ONLY the X25519MLKEM768 group (RFC 10024 / IANA 0x11EC). If the handshake succeeds, the server
negotiated hybrid PQ key exchange; if it fails, the server (or a box in the middle) is classical-only
and that hop is exposed to harvest-now-decrypt-later. Needs an `openssl` binary >= 3.5.
"""
from __future__ import annotations

import re
import subprocess
from typing import NamedTuple

GROUP = "X25519MLKEM768"


def openssl_version(openssl: str = "openssl") -> tuple[int, int]:
    out = subprocess.run([openssl, "version"], capture_output=True, text=True, timeout=10).stdout
    m = re.search(r"OpenSSL (\d+)\.(\d+)", out)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


class ProbeResult(NamedTuple):
    """Outcome of one probe. ``ok`` is True (hybrid PQ negotiated), False (handshake with only the
    hybrid group failed) or None (could not determine: no/old openssl, timeout, bad target)."""
    ok: bool | None
    detail: str


def probe(target: str, openssl: str = "openssl", timeout: float = 15.0) -> ProbeResult:
    """Non-printing check of one ``host[:port]`` target (default port 443)."""
    if not isinstance(target, str) or not target or target.startswith("-") or any(c.isspace() for c in target):
        return ProbeResult(None, "invalid target (expected host:port)")
    if ":" not in target:
        target += ":443"
    try:
        ver = openssl_version(openssl)
    except (OSError, subprocess.SubprocessError):
        return ProbeResult(None, f"cannot run {openssl!r}; install OpenSSL 3.5+ or pass --openssl")
    if ver < (3, 5):
        return ProbeResult(None, f"OpenSSL {ver[0]}.{ver[1]} is too old to offer {GROUP}; "
                                 "use 3.5+ (e.g. the openssl:3.5 container)")
    host = target.rsplit(":", 1)[0]
    try:
        p = subprocess.run([openssl, "s_client", "-connect", target, "-servername", host, "-groups", GROUP,
                            "-tls1_3", "-brief"], input="", capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return ProbeResult(None, f"{target}: timeout")
    except (OSError, subprocess.SubprocessError):
        return ProbeResult(None, f"{target}: cannot run {openssl!r}")
    out = p.stdout + p.stderr
    ok = p.returncode == 0 and ("CONNECTION ESTABLISHED" in out or "Protocol version: TLSv1.3" in out)
    if ok:
        return ProbeResult(True, f"{target}: OK - negotiated hybrid post-quantum key exchange ({GROUP})")
    return ProbeResult(False, f"{target}: NOT PQ - handshake with only {GROUP} offered failed "
                              "(classical-only server or middlebox)")


def check(target: str, openssl: str = "openssl", timeout: float = 15.0) -> bool:
    """Print the result of :func:`probe` and return True only if hybrid PQ was negotiated."""
    result = probe(target, openssl, timeout)
    print(result.detail)
    return result.ok is True
