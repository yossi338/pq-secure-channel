"""
Who holds the long-term signing key.

The PQC-2 gateway itself never needs the long-term identity key: it only holds short-lived HPKE
keys. The identity key signs *key bundles* during rotation, so it can live in an HSM or a cloud KMS
and be used once per rotation. Everything that signs goes through the ``Signer`` interface:

* ``LocalSigner``     - a key file on disk (dev / POC). File mode 0600 is enforced on save.
* ``EnvSigner``       - the private key comes from an environment variable or a mounted secret file
                        (Kubernetes / Vault agent / cloud secret manager), never from the repo.
* ``CommandSigner``   - runs an external command that holds the key: an HSM (PKCS#11) or KMS client.
                        The message goes to stdin, the signature comes back on stdout. This is how an
                        HSM is plugged in without linking vendor code into this package.

All produce standard ``pqchannel.sign`` signatures (default: hybrid Ed25519 + ML-DSA-65), so
verifiers do not care where the key lives.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shlex
import stat
import subprocess
from pathlib import Path
from typing import Protocol, runtime_checkable

from . import sign
from .errors import ConfigurationError, InvalidKeyError, InvalidSignatureError


def fingerprint(public_key: bytes) -> str:
    """SHA-256 of the encoded signer public key (hex). This is what clients pin."""
    return hashlib.sha256(b"pqchannel signer v1\x00" + bytes(public_key)).hexdigest()


@runtime_checkable
class Signer(Protocol):
    @property
    def public_key(self) -> bytes: ...

    def sign(self, message: bytes, context: bytes = b"") -> bytes: ...


class LocalSigner:
    def __init__(self, private_key: bytes):
        self._priv = bytes(private_key)
        self._pub = sign.public_key_from_private(self._priv)

    @property
    def public_key(self) -> bytes:
        return self._pub

    def fingerprint(self) -> str:
        return fingerprint(self._pub)

    def sign(self, message: bytes, context: bytes = b"") -> bytes:
        return sign.sign(self._priv, message, context)

    @classmethod
    def generate(cls, mode: str | None = "hybrid") -> "LocalSigner":
        return cls(sign.generate_keypair(mode=mode).private_key)

    def save(self, path: str | os.PathLike, overwrite: bool = False) -> tuple[Path, Path]:
        path = Path(path)
        if path.exists() and not overwrite:
            raise ConfigurationError(f"{path} already exists; refusing to overwrite a signing identity")
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"type": "pqchannel-signer-private",
                       "private_key": base64.b64encode(self._priv).decode()}, f, indent=2)
        pub = path.with_name(path.name.removesuffix(".json") + ".pub.json")
        pub.write_text(json.dumps(public_record(self._pub), indent=2))
        return path, pub

    @classmethod
    def load(cls, path: str | os.PathLike) -> "LocalSigner":
        path = Path(path)
        try:
            st = path.stat()
            if os.name == "posix" and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
                raise ConfigurationError(f"{path} is readable by group/others; chmod 600 it")
            d = json.loads(path.read_text())
            return cls(base64.b64decode(d["private_key"], validate=True))
        except ConfigurationError:
            raise
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise InvalidKeyError(f"cannot load signer from {path}: {type(exc).__name__}") from None


class EnvSigner(LocalSigner):
    """Private key (base64 of the encoded pqchannel signing key) from ``$VAR`` or from ``$VAR_FILE``."""

    def __init__(self, var: str = "PQC_SIGNER_KEY"):
        raw = os.environ.get(var)
        file_ = os.environ.get(f"{var}_FILE")
        if raw is None and file_:
            raw = Path(file_).read_text().strip()
        if not raw:
            raise ConfigurationError(f"set {var} or {var}_FILE to the base64 signing key")
        try:
            super().__init__(base64.b64decode(raw, validate=True))
        except ValueError:
            raise InvalidKeyError(f"{var} is not a valid base64 signing key") from None


class CommandSigner:
    """Delegates signing to an external program (HSM / KMS client).

    ``command`` receives the domain-separated message on stdin and must print the base64 of the
    encoded ``pqchannel.sign`` signature on stdout. ``public_key`` is the encoded public key that the
    HSM key corresponds to; every signature is verified against it before use, so a misconfigured
    or compromised helper cannot make the gateway publish a bundle that clients would reject.
    """

    def __init__(self, command: str | list[str], public_key: bytes, timeout: float = 30.0):
        self.command = shlex.split(command) if isinstance(command, str) else list(command)
        self._pub = bytes(public_key)
        self.timeout = timeout

    @property
    def public_key(self) -> bytes:
        return self._pub

    def fingerprint(self) -> str:
        return fingerprint(self._pub)

    def sign(self, message: bytes, context: bytes = b"") -> bytes:
        env = dict(os.environ, PQC_SIGN_CONTEXT=base64.b64encode(context).decode())
        try:
            p = subprocess.run(self.command, input=bytes(message), capture_output=True, timeout=self.timeout,
                               env=env, check=True)
            sig = base64.b64decode(p.stdout.strip(), validate=True)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            raise ConfigurationError(f"external signer failed: {type(exc).__name__}") from None
        try:
            sign.verify(self._pub, message, sig, context)
        except InvalidSignatureError:
            raise ConfigurationError("external signer returned a signature that does not verify") from None
        return sig


def public_record(public_key: bytes) -> dict:
    return {"type": "pqchannel-signer-public", "public_key": base64.b64encode(public_key).decode(),
            "fingerprint": fingerprint(public_key)}


def load_public(path: str | os.PathLike) -> bytes:
    d = json.loads(Path(path).read_text())
    return base64.b64decode(d["public_key"], validate=True)
