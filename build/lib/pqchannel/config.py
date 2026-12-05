"""
Configuration of the developer API (kem / sign / envelope).

Resolution order (first match wins), so the mode can be switched WITHOUT code changes:

1. explicit arguments passed by the caller (``kem.generate_keypair(mode="pq")``)
2. environment variables  ``PQC_MODE``, ``PQC_KEM``, ``PQC_SIG``
3. a config file: the path in ``PQC_CONFIG``, else ``./pqc.toml`` / ``./pqc.json`` if present
4. built-in defaults: mode = "hybrid", ML-KEM-768, ML-DSA-65

Modes
-----
hybrid  classical + post-quantum together (default, recommended during migration)
pq      post-quantum only (ML-KEM / ML-DSA)
off     classical only (X25519 / Ed25519). The post-quantum layer is bypassed for tests or
        legacy interop; the API and return types stay identical. A warning is logged.
"""
from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path

from .errors import ConfigurationError

log = logging.getLogger("pqchannel.config")

MODES = ("off", "hybrid", "pq")
KEM_PARAMS = ("ML-KEM-768", "ML-KEM-1024")
SIG_PARAMS = ("ML-DSA-65", "ML-DSA-87")

DEFAULT_MODE = "hybrid"
DEFAULT_KEM = "ML-KEM-768"
DEFAULT_SIG = "ML-DSA-65"


_warned_off = False


@dataclass(frozen=True)
class Settings:
    mode: str = DEFAULT_MODE
    kem: str = DEFAULT_KEM
    sig: str = DEFAULT_SIG


def _read_file(path: Path) -> dict:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigurationError(f"cannot read config file {path}: {exc.strerror}") from None
    try:
        if path.suffix == ".toml":
            try:
                import tomllib  # Python 3.11+
            except ModuleNotFoundError:  # pragma: no cover - Python 3.10
                import tomli as tomllib
            data = tomllib.loads(text)
        else:
            data = json.loads(text)
    except (ValueError, TypeError) as exc:
        raise ConfigurationError(f"invalid config file {path}: {exc}") from None
    section = data.get("pqc", data) if isinstance(data, dict) else None
    if not isinstance(section, dict):
        raise ConfigurationError(f"config file {path} must contain a [pqc] table / object")
    return section


def _file_settings() -> dict:
    explicit = os.environ.get("PQC_CONFIG")
    if explicit:
        return _read_file(Path(explicit))
    for candidate in (Path("pqc.toml"), Path("pqc.json")):
        if candidate.is_file():
            return _read_file(candidate)
    return {}


def _norm(value: str | None) -> str | None:
    return None if value is None else str(value).strip()


def resolve(mode: str | None = None, kem: str | None = None, sig: str | None = None) -> Settings:
    """Return the effective settings, validated. Raises ConfigurationError."""
    file_cfg = _file_settings()
    m = _norm(mode) or _norm(os.environ.get("PQC_MODE")) or _norm(file_cfg.get("mode")) or DEFAULT_MODE
    k = _norm(kem) or _norm(os.environ.get("PQC_KEM")) or _norm(file_cfg.get("kem")) or DEFAULT_KEM
    s = _norm(sig) or _norm(os.environ.get("PQC_SIG")) or _norm(file_cfg.get("sig")) or DEFAULT_SIG
    m = m.lower()
    k, s = k.upper(), s.upper()
    if m not in MODES:
        raise ConfigurationError(f"unknown mode {m!r}; expected one of {', '.join(MODES)}")
    if k not in KEM_PARAMS:
        raise ConfigurationError(f"unsupported KEM {k!r}; expected one of {', '.join(KEM_PARAMS)}")
    if s not in SIG_PARAMS:
        raise ConfigurationError(f"unsupported signature {s!r}; expected one of {', '.join(SIG_PARAMS)}")
    global _warned_off
    if m == "off" and not _warned_off:
        _warned_off = True
        log.warning("PQC_MODE=off: post-quantum protection is DISABLED (classical algorithms only)")
    return Settings(mode=m, kem=k, sig=s)
