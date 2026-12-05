"""Loading / saving channel identity key files."""
from __future__ import annotations

import json
import os
from pathlib import Path

from .crypto import IdentityKey, IdentityPublicKey
from .errors import ConfigurationError, InvalidKeyError


def save_identity(identity: IdentityKey, path: str | os.PathLike, overwrite: bool = False) -> tuple[Path, Path]:
    """Write <path> (private, mode 0600) and <path stem>.pub.json (public, safe to share).

    Refuses to overwrite an existing identity unless ``overwrite=True``: replacing it breaks
    every client that pinned the old fingerprint.
    """
    path = Path(path)
    if path.exists() and not overwrite:
        raise ConfigurationError(f"{path} already exists; refusing to overwrite a server identity")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)  # also tighten a pre-existing file
        with os.fdopen(fd, "w") as f:
            json.dump(identity.to_dict(), f, indent=2)
    except BaseException:
        raise
    pub_path = path.with_name(path.name.removesuffix(".json") + ".pub.json")
    pub_path.write_text(json.dumps(identity.public().to_dict(), indent=2))
    return path, pub_path


def load_identity(path: str | os.PathLike) -> IdentityKey:
    try:
        return IdentityKey.from_dict(json.loads(Path(path).read_text()))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise InvalidKeyError(f"cannot load identity from {path}: {type(exc).__name__}") from None


def load_public_identity(path: str | os.PathLike) -> IdentityPublicKey:
    """Load a public identity. For a private file, derive the public key from the seeds
    (not from the stored "public" block, which could be stale or edited)."""
    d = json.loads(Path(path).read_text())
    if "ed25519_seed" in d:
        return IdentityKey.from_dict(d).public()
    return IdentityPublicKey.from_dict(d.get("public", d))
