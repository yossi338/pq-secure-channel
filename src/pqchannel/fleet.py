"""
Fleet-wide crypto-agility: switch every device to new algorithms with one signed policy, and prove
it with a drill.

    from pqchannel import fleet
    from pqchannel.signers import LocalSigner

    cp = LocalSigner.generate()                                       # control-plane signer
    blob = fleet.make_policy("meters-eu", serial=7, mode="pq", kem="ML-KEM-1024",
                             sig="ML-DSA-87", drill=True).sign(cp)

    # on each device (the control-plane public key is pinned at provisioning)
    agent = fleet.DeviceAgent("meter-0042", "state.json", cp.public_key, fleet="meters-eu",
                              device_signing_key=device_key)
    report = agent.apply(blob)          # verify -> self-test new settings -> commit state -> signed report

    # back on the control plane
    drill = fleet.aggregate(blob, reports, cp, device_pubs=pubs, expected=device_ids)
    fleet.verify_drill(drill, cp.public_key)

Signed objects are JSON ``{"<kind>": {...}, "signature": base64, "signer": fingerprint}``. The
signature covers the canonical encoding of the inner object (sorted keys, no whitespace, UTF-8) with
a per-kind context string, so a report can never be passed off as a policy or a drill.

Rollback / replay protection: a device accepts only a policy whose ``serial`` is strictly greater
than the one it has applied. A deliberate downgrade (pq -> hybrid -> off, ML-KEM-1024 -> 768,
ML-DSA-87 -> 65) is therefore issued as a NEW, higher serial: explicit, signed and auditable. Such a
policy is accepted but produces warnings in the device report and the drill report.

Status: prototype, not externally reviewed.
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import logging
import os
import random
import statistics
import tempfile
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Callable, Iterable, Mapping

from . import config
from .errors import ConfigurationError, InvalidKeyError, InvalidSignatureError, PQCError

log = logging.getLogger("pqchannel.fleet")

POLICY_FORMAT = "pqchannel-fleet-policy"
REPORT_FORMAT = "pqchannel-fleet-report"
DRILL_FORMAT = "pqchannel-fleet-drill"
STATE_FORMAT = "pqchannel-fleet-state"
VERSION = 1

POLICY_CONTEXT = b"pqchannel fleet policy v1"
REPORT_CONTEXT = b"pqchannel fleet report v1"
DRILL_CONTEXT = b"pqchannel fleet drill v1"

MAX_POLICY_BYTES = 64 * 1024
MAX_REPORT_BYTES = 256 * 1024
MAX_DRILL_BYTES = 64 * 1024 * 1024
MAX_ID_LEN = 128
DEFAULT_LEEWAY = 60  # seconds of tolerated clock skew for not_before / expires_at
DEFAULT_MAX_AGE_WITHOUT_STATE = 24 * 3600  # fresh / state-less devices reject policies issued before this
MAX_SERIAL = 2 ** 53 - 1        # exact in every JSON implementation
DEFAULT_MAX_SERIAL_STEP = 1_000_000  # a policy may not skip further ahead than this
MAX_SIGNERS = 4

_MODE_RANK = {"off": 0, "hybrid": 1, "pq": 2}
_KEM_RANK = {"ML-KEM-768": 0, "ML-KEM-1024": 1}
_SIG_RANK = {"ML-DSA-65": 0, "ML-DSA-87": 1}
_POLICY_FIELDS = ("format", "version", "fleet", "serial", "mode", "kem", "sig",
                  "issued_at", "not_before", "expires_at", "drill")
_POLICY_OPTIONAL = ("signers",)   # only present when set, so earlier policies are unchanged


# --------------------------------------------------------------------------- errors
class FleetError(PQCError):
    """A fleet policy / report / drill was rejected. ``code`` is a short machine-readable reason."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class FleetSignatureError(FleetError, InvalidSignatureError):
    """Signature missing, wrong signer or not valid."""


# --------------------------------------------------------------------------- encoding helpers
def canonical(obj) -> bytes:
    """Sorted-keys compact JSON, UTF-8. This is what is signed."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _no_dupes(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate key {k!r}")
        d[k] = v
    return d


def _load_json(data, limit: int, what: str) -> dict:
    if isinstance(data, dict):
        return data
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, (bytes, bytearray)):
        raise FleetError("malformed", f"{what} must be bytes, str or dict")
    if len(data) > limit:
        raise FleetError("malformed", f"{what} is larger than {limit} bytes")
    try:
        obj = json.loads(bytes(data).decode("utf-8"), object_pairs_hook=_no_dupes)
    except (UnicodeDecodeError, ValueError):
        raise FleetError("malformed", f"{what} is not valid JSON") from None
    if not isinstance(obj, dict):
        raise FleetError("malformed", f"{what} must be a JSON object")
    return obj


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _sign_obj(kind: str, inner: dict, signer, context: bytes) -> bytes:
    from .signers import fingerprint

    sig = signer.sign(canonical(inner), context)
    out = {kind: inner, "signature": _b64(sig), "signer": fingerprint(signer.public_key)}
    return (json.dumps(out, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _split(blob, kind: str, limit: int) -> tuple[dict, dict]:
    outer = _load_json(blob, limit, kind)
    inner = outer.get(kind)
    if not isinstance(inner, dict) or set(outer) - {kind, "signature", "signer"}:
        raise FleetError("malformed", f"not a signed {kind}")
    return outer, inner


def _pins(pub) -> list[bytes]:
    """One pinned public key, or several (rotation: current and next)."""
    if isinstance(pub, (bytes, bytearray, memoryview)):
        return [bytes(pub)]
    pins = [bytes(p) for p in pub]
    if not pins:
        raise ConfigurationError("at least one pinned signer key is required")
    return pins


def _verify_sig(outer: dict, inner: dict, pub, context: bytes, what: str) -> None:
    """``pub``: the pinned key, or a list of them; the one named by ``signer`` (or any) must verify."""
    from . import sign
    from .signers import fingerprint

    sig_b64 = outer.get("signature")
    if not isinstance(sig_b64, str) or not sig_b64:
        raise FleetSignatureError("bad_signature", f"{what} is not signed")
    pins = _pins(pub)
    if outer.get("signer") is not None:
        pins = [p for p in pins if fingerprint(p) == outer.get("signer")]
        if not pins:
            raise FleetSignatureError("bad_signature", f"{what} was signed by a different key than the pinned one")
    for p in pins:
        try:
            sig = base64.b64decode(sig_b64, validate=True)
            sign.verify(p, canonical(inner), sig, context)
            return
        except (ValueError, InvalidKeyError, InvalidSignatureError):
            continue
    raise FleetSignatureError("bad_signature", f"{what} signature is not valid")


def digest(inner: dict) -> str:
    """SHA-256 (hex) of the canonical encoding of a policy object; binds reports to one policy."""
    return hashlib.sha256(canonical(inner)).hexdigest()


def _now(now) -> int:
    return int(time.time()) if now is None else int(now)


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _check_id(value, what: str) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_ID_LEN or not value.isprintable():
        raise FleetError("malformed", f"{what} must be a printable string of 1..{MAX_ID_LEN} characters")
    return value


def _settings_dict(mode: str, kem: str, sig: str) -> dict:
    return {"mode": mode, "kem": kem, "sig": sig}


# --------------------------------------------------------------------------- policy
@dataclass(frozen=True)
class Policy:
    fleet: str
    serial: int
    mode: str
    kem: str
    sig: str
    issued_at: int
    not_before: int
    expires_at: int
    drill: bool = False
    format: str = POLICY_FORMAT
    version: int = VERSION
    signers: tuple[str, ...] | None = None   # set: devices trust exactly these keys from now on

    def __post_init__(self):
        self.validate()

    def validate(self) -> None:
        if self.format != POLICY_FORMAT or self.version != VERSION or not _is_int(self.version):
            raise FleetError("malformed", "not a version 1 fleet policy")
        _check_id(self.fleet, "fleet")
        if not _is_int(self.serial) or not 1 <= self.serial <= MAX_SERIAL:
            raise FleetError("malformed", f"serial must be an integer from 1 to {MAX_SERIAL}")
        if self.mode not in config.MODES:
            raise FleetError("malformed", f"mode must be one of {', '.join(config.MODES)}")
        if self.kem not in config.KEM_PARAMS:
            raise FleetError("malformed", f"kem must be one of {', '.join(config.KEM_PARAMS)}")
        if self.sig not in config.SIG_PARAMS:
            raise FleetError("malformed", f"sig must be one of {', '.join(config.SIG_PARAMS)}")
        for name in ("issued_at", "not_before", "expires_at"):
            if not _is_int(getattr(self, name)) or getattr(self, name) < 0:
                raise FleetError("malformed", f"{name} must be a unix time (integer seconds)")
        if self.expires_at <= self.not_before:
            raise FleetError("malformed", "expires_at must be after not_before")
        if not isinstance(self.drill, bool):
            raise FleetError("malformed", "drill must be true or false")
        if self.signers is not None:
            if isinstance(self.signers, list):
                object.__setattr__(self, "signers", tuple(self.signers))
            if (not isinstance(self.signers, tuple) or not 1 <= len(self.signers) <= MAX_SIGNERS
                    or len(set(self.signers)) != len(self.signers)):
                raise FleetError("malformed", f"signers must list 1 to {MAX_SIGNERS} distinct public keys")
            for k in self.signers:
                try:
                    if not isinstance(k, str) or not base64.b64decode(k, validate=True):
                        raise ValueError
                except ValueError:
                    raise FleetError("malformed", "signers must be base64 public keys") from None

    def to_dict(self) -> dict:
        d = {k: getattr(self, k) for k in _POLICY_FIELDS}
        if self.signers is not None:
            d["signers"] = list(self.signers)
        return d

    def signer_keys(self) -> list[bytes] | None:
        return None if self.signers is None else [base64.b64decode(k) for k in self.signers]

    def canonical(self) -> bytes:
        return canonical(self.to_dict())

    def digest(self) -> str:
        return digest(self.to_dict())

    def settings(self) -> dict:
        return _settings_dict(self.mode, self.kem, self.sig)

    def sign(self, signer) -> bytes:
        """Return the signed policy blob (JSON bytes). ``signer``: any pqchannel.signers Signer."""
        return _sign_obj("policy", self.to_dict(), signer, POLICY_CONTEXT)

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        if not isinstance(d, dict) or not set(_POLICY_FIELDS) <= set(d) <= set(_POLICY_FIELDS + _POLICY_OPTIONAL):
            raise FleetError("malformed", "fleet policy has missing or unknown fields")
        try:
            return cls(**d)
        except TypeError:
            raise FleetError("malformed", "fleet policy has invalid fields") from None


def make_policy(fleet: str, serial: int, mode: str = "pq", kem: str = "ML-KEM-1024", sig: str = "ML-DSA-87",
                *, drill: bool = False, not_before: int | None = None, valid_days: float = 7,
                now: int | None = None, signers=None) -> Policy:
    """Build a policy with ``issued_at = now``, ``not_before`` (default now), ``expires_at = not_before + valid_days``.

    ``signers``: optional list of control-plane public keys (bytes). A device that applies the policy
    trusts exactly these keys for later policies: add the next key to rotate, leave a key out to
    revoke it. The policy itself must be signed by a key the device trusts now."""
    t = _now(now)
    nb = t if not_before is None else int(not_before)
    return Policy(fleet=fleet, serial=serial, mode=str(mode).lower(), kem=str(kem).upper(), sig=str(sig).upper(),
                  issued_at=t, not_before=nb, expires_at=nb + int(valid_days * 86400), drill=bool(drill),
                  signers=None if signers is None else tuple(_b64(bytes(k)) for k in signers))


def parse_policy(blob) -> Policy:
    """Parse WITHOUT verifying the signature (for display / aggregation bookkeeping only)."""
    _, inner = _split(blob, "policy", MAX_POLICY_BYTES)
    return Policy.from_dict(inner)


def verify_policy(blob, pinned_signer_pub, *, current_serial: int, fleet: str, now: int | None = None,
                  leeway: int = DEFAULT_LEEWAY, max_serial_step: int | None = DEFAULT_MAX_SERIAL_STEP) -> Policy:
    """Verify a signed policy for one device. ``pinned_signer_pub``: one key or a list (rotation).
    Raises FleetError (``.code``):

    bad_signature, malformed, wrong_fleet, not_yet_valid, expired, replay (serial <= current_serial),
    serial_jump (serial > current_serial + max_serial_step: a typo or a stolen key could otherwise set
    a serial so high that no later policy is ever accepted).
    Signature first: nothing in an unauthenticated policy is trusted, not even its error-relevant fields.
    """
    outer, inner = _split(blob, "policy", MAX_POLICY_BYTES)
    _verify_sig(outer, inner, pinned_signer_pub, POLICY_CONTEXT, "policy")
    p = Policy.from_dict(inner)
    if p.fleet != fleet:
        raise FleetError("wrong_fleet", "policy is for a different fleet")
    t = _now(now)
    if t + leeway < p.not_before:
        raise FleetError("not_yet_valid", "policy is not valid yet")
    if t - leeway >= p.expires_at:
        raise FleetError("expired", "policy has expired")
    if p.serial <= int(current_serial):
        raise FleetError("replay", f"policy serial {p.serial} is not newer than the applied serial {current_serial}")
    if max_serial_step is not None and p.serial - int(current_serial) > max_serial_step:
        raise FleetError("serial_jump", f"policy serial {p.serial} skips more than {max_serial_step} "
                                        f"past the applied serial {current_serial}")
    return p


def downgrade_warnings(old: Mapping, new: Mapping) -> list[str]:
    """Human-readable warnings for every dimension in which ``new`` is weaker than ``old``."""
    out = []
    if _MODE_RANK.get(new.get("mode"), 0) < _MODE_RANK.get(old.get("mode"), 0):
        out.append(f"mode downgrade {old['mode']} -> {new['mode']}")
    if _KEM_RANK.get(new.get("kem"), 0) < _KEM_RANK.get(old.get("kem"), 0):
        out.append(f"KEM downgrade {old['kem']} -> {new['kem']}")
    if _SIG_RANK.get(new.get("sig"), 0) < _SIG_RANK.get(old.get("sig"), 0):
        out.append(f"signature downgrade {old['sig']} -> {new['sig']}")
    if new.get("mode") == "off":
        out.append("mode off: post-quantum protection is DISABLED")
    return out


# --------------------------------------------------------------------------- self-test
def _check_kem_keygen(ctx):
    from . import _schemes as S
    from . import kem

    ctx["kem_keys"] = keys = kem.generate_keypair(mode=ctx["mode"], param=ctx["kem"])
    want = S.kem_scheme_for(ctx["mode"], ctx["kem"]).name
    if keys.scheme != want:
        raise PQCError("KEM key pair is not of the requested scheme")
    ctx["kem_scheme"] = keys.scheme


def _check_kem_roundtrip(ctx):
    from . import kem

    keys = ctx["kem_keys"]
    ct, ss = kem.encapsulate(keys.public_key)
    if kem.decapsulate(keys.private_key, ct) != ss:
        raise PQCError("KEM shared secrets differ")


def _check_envelope(ctx):
    from . import envelope

    keys = ctx["kem_keys"]
    msg = os.urandom(32)
    sealed = envelope.seal(keys.public_key, msg, aad=b"pqchannel fleet self-test")
    if envelope.open(keys.private_key, sealed, aad=b"pqchannel fleet self-test") != msg:
        raise PQCError("envelope round trip mismatch")
    tampered = bytearray(sealed)
    tampered[-1] ^= 1
    try:
        envelope.open(keys.private_key, bytes(tampered), aad=b"pqchannel fleet self-test")
    except PQCError:
        return
    raise PQCError("tampered envelope was accepted")


def _check_sign(ctx):
    from . import _schemes as S
    from . import sign

    ctx["sig_keys"] = keys = sign.generate_keypair(mode=ctx["mode"], param=ctx["sig"])
    if keys.scheme != S.sig_scheme_for(ctx["mode"], ctx["sig"]).name:
        raise PQCError("signature key pair is not of the requested scheme")
    ctx["sig_scheme"] = keys.scheme
    s = sign.sign(keys.private_key, b"fleet self-test", context=b"pqchannel fleet self-test")
    sign.verify(keys.public_key, b"fleet self-test", s, context=b"pqchannel fleet self-test")
    if sign.is_valid(keys.public_key, b"fleet self-test!", s, context=b"pqchannel fleet self-test"):
        raise PQCError("signature verified over a different message")


def _check_session(ctx):
    from . import session

    kk, sk = ctx["kem_keys"], ctx["sig_keys"]
    dev_id = b"fleet-self-test"
    # the self-test exercises whatever mode the policy chose; policy warnings flag classical-only
    server = session.SessionServer(kk.private_key, device_keys={dev_id: sk.public_key}, allow_classical=True)
    dev, hello = session.DeviceSession.connect(kk.public_key, device_id=dev_id, signing_key=sk.private_key,
                                               allow_classical=True)
    s = server.accept(hello)
    if not s.authenticated:
        raise PQCError("session hello was not authenticated")
    _, up = server.open(dev.seal(b"ping", aad=b"up"), aad=b"up")
    down = dev.open(s.seal(b"pong", aad=b"down"), aad=b"down")
    if (up, down) != (b"ping", b"pong"):
        raise PQCError("session round trip mismatch")


SELF_TEST_CHECKS: tuple[tuple[str, Callable], ...] = (
    ("kem_keygen", _check_kem_keygen),
    ("kem_roundtrip", _check_kem_roundtrip),
    ("envelope", _check_envelope),
    ("sign_verify", _check_sign),
    ("session", _check_session),
)


def self_test(mode: str, kem: str, sig: str, *, fail: Iterable[str] = ()) -> tuple[bool, list[dict], str | None]:
    """Run every check in the given settings. Returns (ok, checks, failed_check_name).

    ``fail``: names of checks to force-fail (fault injection for drills/tests). Stops at the first
    failure. Check results carry only names, booleans and timings; never key material.
    """
    fail = set(fail)
    ctx = {"mode": mode, "kem": kem, "sig": sig}
    checks = []
    for name, fn in SELF_TEST_CHECKS:
        t0 = time.perf_counter()
        ok = True
        try:
            if name in fail:
                raise PQCError("injected failure")
            fn(ctx)
        except Exception:  # noqa: BLE001 - any failure of the new settings must abort the switch
            ok = False
        checks.append({"name": name, "ok": ok, "ms": round((time.perf_counter() - t0) * 1000, 3)})
        if not ok:
            return False, checks, name
    ctx.clear()  # drop the throw-away keys
    return True, checks, None


# --------------------------------------------------------------------------- device side
@dataclass
class DeviceReport:
    device_id: str
    fleet: str
    serial: int | None              # serial of the policy this report is about (as claimed if rejected)
    policy_digest: str | None
    ok: bool
    previous: dict
    new: dict | None
    checks: list = field(default_factory=list)
    total_ms: float = 0.0
    error: str | None = None
    warnings: list = field(default_factory=list)
    drill: bool = False
    state_serial: int = 0           # serial in effect after this apply
    reported_at: int = 0
    device_key: str | None = None   # fingerprint of the key that signed the report
    format: str = REPORT_FORMAT
    version: int = VERSION

    def to_dict(self) -> dict:
        return asdict(self)

    def sign(self, signer=None) -> bytes:
        """Signed (or, without a signer, unsigned) report blob."""
        if signer is None:
            d = self.to_dict()
            return (json.dumps({"report": d, "signature": None, "signer": None}, indent=2, sort_keys=True,
                               ensure_ascii=False) + "\n").encode("utf-8")
        return _sign_obj("report", self.to_dict(), signer, REPORT_CONTEXT)


def _as_signer(key):
    if key is None:
        return None
    if isinstance(key, (bytes, bytearray)):
        from .signers import LocalSigner
        return LocalSigner(bytes(key))
    return key


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    if hasattr(os, "O_DIRECTORY"):
        try:
            dfd = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass


class DeviceAgent:
    """Applies signed policies on one device and keeps its persistent crypto state.

    State (JSON, written atomically with mode 0600): fleet, serial, mode, kem, sig, applied_at,
    policy_digest. Before the first policy the device runs ``config.resolve()`` settings at serial 0.
    Applications read the effective settings with :meth:`settings`.

    Rollback protection lives in the state file. If it is lost (or deleted by an attacker with file
    access), two cheap mitigations limit re-applying old signed policies:

    * ``min_serial``: a provisioned floor (e.g. burned in at manufacturing / stored in a hardware
      monotonic counter); policies with ``serial <= min_serial`` are always rejected.
    * ``max_policy_age_without_state`` (seconds, default 24 h, ``None`` = off): while the device has
      never applied a policy, it rejects policies issued longer ago than this (error ``too_old``).

    ``pinned_signer_pub``: the provisioned control-plane key, or a list (current and next). Once a
    policy with ``signers`` is applied, the state file holds the trusted keys and they replace the
    provisioned ones (rotation and revocation). ``max_serial_step``: see :func:`verify_policy`.
    On POSIX the state file must not be writable by group or others (it carries the rollback serial
    and the trusted keys); the agent refuses to load one that is.
    """

    def __init__(self, device_id: str, state_path, pinned_signer_pub: bytes, device_signing_key=None, *,
                 fleet: str | None = None, fail_checks: Iterable[str] = (), leeway: int = DEFAULT_LEEWAY,
                 min_serial: int = 0, max_policy_age_without_state: int | None = DEFAULT_MAX_AGE_WITHOUT_STATE,
                 max_serial_step: int | None = DEFAULT_MAX_SERIAL_STEP):
        if not _is_int(min_serial) or min_serial < 0:
            raise ConfigurationError("min_serial must be an integer >= 0")
        self.min_serial = min_serial
        self.max_policy_age_without_state = max_policy_age_without_state
        self.device_id = _check_id(device_id, "device_id")
        self.state_path = Path(state_path)
        self.pinned = _pins(pinned_signer_pub)
        self.max_serial_step = max_serial_step
        self.signer = _as_signer(device_signing_key)
        self.fail_checks = tuple(fail_checks)
        self.leeway = leeway
        self.state = self._load()
        if fleet is not None and self.state.get("fleet") not in (None, fleet):
            raise ConfigurationError("state file belongs to a different fleet")
        self.fleet = fleet or self.state.get("fleet")
        if not self.fleet:
            raise ConfigurationError("the device's fleet is unknown: pass fleet= (or a state file that has one)")

    def _load(self) -> dict:
        try:
            raw = self.state_path.read_bytes()
        except FileNotFoundError:
            s = config.resolve()
            return {"format": STATE_FORMAT, "version": VERSION, "device_id": self.device_id, "fleet": None,
                    "serial": 0, "mode": s.mode, "kem": s.kem, "sig": s.sig, "applied_at": None,
                    "policy_digest": None}
        if os.name == "posix" and self.state_path.stat().st_mode & 0o022:
            raise ConfigurationError(f"{self.state_path} is writable by group or others; chmod 600 it")
        try:
            st = json.loads(raw)
            ok = (st.get("format") == STATE_FORMAT and _is_int(st.get("serial")) and st["mode"] in config.MODES
                  and st["kem"] in config.KEM_PARAMS and st["sig"] in config.SIG_PARAMS)
        except (ValueError, KeyError, TypeError, AttributeError):
            ok = False
        if not ok:
            raise ConfigurationError(f"{self.state_path} is not a valid fleet state file")
        if st.get("device_id") not in (None, self.device_id):
            raise ConfigurationError(f"{self.state_path} belongs to a different device")
        if st.get("signers") is not None:
            try:
                if not (isinstance(st["signers"], list) and 1 <= len(st["signers"]) <= MAX_SIGNERS):
                    raise ValueError
                [base64.b64decode(k, validate=True) for k in st["signers"]]
            except (ValueError, TypeError):
                raise ConfigurationError(f"{self.state_path} has an invalid signers list") from None
        return st

    def trusted_signers(self) -> list[bytes]:
        """Control-plane keys accepted for the next policy: from the state once a policy set them,
        otherwise the provisioned pins."""
        if self.state.get("signers"):
            return [base64.b64decode(k) for k in self.state["signers"]]
        return list(self.pinned)

    def settings(self) -> config.Settings:
        return config.Settings(mode=self.state["mode"], kem=self.state["kem"], sig=self.state["sig"])

    @property
    def serial(self) -> int:
        """Highest serial this device must not go back to: max(applied serial, provisioned floor)."""
        return max(int(self.state["serial"]), self.min_serial)

    def apply(self, policy_blob, *, now: int | None = None) -> DeviceReport:
        t_start = time.perf_counter()
        previous = _settings_dict(self.state["mode"], self.state["kem"], self.state["sig"])
        claimed_serial, pdigest, drill = None, None, False
        try:
            _, inner = _split(policy_blob, "policy", MAX_POLICY_BYTES)
            pdigest = digest(inner)
            claimed_serial = inner.get("serial") if _is_int(inner.get("serial")) else None
            drill = inner.get("drill") is True
        except FleetError:
            pass

        def report(ok, new, checks=(), error=None, warnings=()):
            r = DeviceReport(
                device_id=self.device_id, fleet=self.fleet, serial=claimed_serial, policy_digest=pdigest, ok=ok,
                previous=previous, new=new, checks=list(checks), error=error, warnings=list(warnings),
                drill=drill, state_serial=self.serial, reported_at=_now(now),
                total_ms=round((time.perf_counter() - t_start) * 1000, 3),
                device_key=self.signer.fingerprint() if self.signer is not None and hasattr(self.signer, "fingerprint")
                else None)
            return r

        try:
            p = verify_policy(policy_blob, self.trusted_signers(), current_serial=self.serial, fleet=self.fleet,
                              now=now, leeway=self.leeway, max_serial_step=self.max_serial_step)
            if (self.state.get("applied_at") is None and self.max_policy_age_without_state is not None
                    and _now(now) - p.issued_at > self.max_policy_age_without_state):
                raise FleetError("too_old", "device has no fleet state and the policy is older than allowed")
        except FleetError as exc:
            log.warning("fleet policy rejected on %s: %s", self.device_id, exc.code)
            return self._finish(report(False, None, error=exc.code))

        warnings = downgrade_warnings(previous, p.settings())
        for w in warnings:
            log.warning("fleet policy serial %d on %s: %s", p.serial, self.device_id, w)
        ok, checks, failed = self_test(p.mode, p.kem, p.sig, fail=self.fail_checks)
        if not ok:
            log.warning("fleet self-test %s failed on %s; keeping serial %d", failed, self.device_id, self.serial)
            return self._finish(report(False, p.settings(), checks, f"selftest_failed:{failed}", warnings))
        new_state = {"format": STATE_FORMAT, "version": VERSION, "device_id": self.device_id, "fleet": p.fleet,
                     "serial": p.serial, **p.settings(), "applied_at": _now(now), "policy_digest": p.digest()}
        signers = list(p.signers) if p.signers is not None else self.state.get("signers")
        if signers is not None:
            new_state["signers"] = signers
        try:
            _atomic_write(self.state_path, (json.dumps(new_state, indent=2, sort_keys=True) + "\n").encode())
        except OSError:
            return self._finish(report(False, p.settings(), checks, "state_write_failed", warnings))
        self.state = new_state
        return self._finish(report(True, p.settings(), checks, None, warnings))

    def _finish(self, r: DeviceReport) -> DeviceReport:
        self.last_report_blob = r.sign(self.signer)
        return r


# --------------------------------------------------------------------------- control plane side
def _stats(values: list[float]) -> dict:
    if not values:
        return {"count": 0, "min": None, "median": None, "p95": None, "max": None}
    v = sorted(values)
    p95 = v[min(len(v) - 1, max(0, int(round(0.95 * len(v) + 0.5)) - 1))]
    return {"count": len(v), "min": round(v[0], 3), "median": round(statistics.median(v), 3),
            "p95": round(p95, 3), "max": round(v[-1], 3)}


def _decode_pub(v) -> bytes:
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    if isinstance(v, str):
        return base64.b64decode(v, validate=True)
    if isinstance(v, dict) and "public_key" in v:
        return base64.b64decode(v["public_key"], validate=True)
    raise ValueError("bad public key")


MAX_WARNINGS = 16
MAX_TEXT_LEN = 200
_REPORT_ERRORS = {"bad_signature", "malformed", "wrong_fleet", "not_yet_valid", "expired", "replay", "too_old",
                  "state_write_failed", "serial_jump"}


def _known_error(err) -> bool:
    if not isinstance(err, str):
        return False
    if err.startswith("selftest_failed:"):
        name = err[len("selftest_failed:"):]
        return 0 < len(name) <= 32 and name.replace("_", "").isalnum() and name.isascii()
    return err in _REPORT_ERRORS


def _valid_settings(v, allow_none: bool) -> dict | None:
    if v is None and allow_none:
        return None
    if (not isinstance(v, dict) or set(v) != {"mode", "kem", "sig"} or v["mode"] not in config.MODES
            or v["kem"] not in config.KEM_PARAMS or v["sig"] not in config.SIG_PARAMS):
        raise FleetError("malformed", "bad settings in report")
    return {"mode": v["mode"], "kem": v["kem"], "sig": v["sig"]}


_REPORT_FIELDS = {f.name for f in fields(DeviceReport)}


def _validate_report(r: dict) -> dict:
    """Strictly type-check a device report. Returns a clean copy of the fields the drill uses;
    raises FleetError("malformed") for anything unexpected (never TypeError/KeyError)."""
    if r.get("format") != REPORT_FORMAT or r.get("version") != VERSION or not isinstance(r.get("ok"), bool):
        raise FleetError("malformed", "not a version 1 fleet report")
    if set(r) != _REPORT_FIELDS:
        raise FleetError("malformed", "report has missing or unknown fields")
    fleet_name = _check_id(r.get("fleet"), "fleet")
    serial = r.get("serial")
    if serial is not None and not _is_int(serial):
        raise FleetError("malformed", "bad serial")
    pd = r.get("policy_digest")
    if pd is not None and (not isinstance(pd, str) or len(pd) != 64
                           or any(c not in "0123456789abcdef" for c in pd)):
        raise FleetError("malformed", "bad policy digest")
    err = r.get("error")
    if err is not None and not _known_error(err):
        raise FleetError("malformed", "unknown error code")
    if r["ok"] != (err is None):
        raise FleetError("malformed", "ok and error disagree")
    ms = r.get("total_ms")
    if isinstance(ms, bool) or not isinstance(ms, (int, float)) or not 0 <= ms < 1e9:  # also rejects NaN
        raise FleetError("malformed", "bad total_ms")
    w = r.get("warnings")
    if (not isinstance(w, list) or len(w) > MAX_WARNINGS
            or not all(isinstance(x, str) and 0 < len(x) <= MAX_TEXT_LEN and x.isprintable() for x in w)):
        raise FleetError("malformed", "bad warnings")
    return {"fleet": fleet_name, "serial": serial, "policy_digest": pd, "ok": r["ok"], "error": err,
            "previous": _valid_settings(r.get("previous"), False), "new": _valid_settings(r.get("new"), True),
            "total_ms": round(float(ms), 3), "warnings": list(w)}


def aggregate(policy_blob, reports: Iterable, signer, device_pubs: Mapping | None = None,
              expected: Iterable[str] | None = None, *, policy_signer_pub: bytes | None = None,
              now: int | None = None) -> bytes:
    """Build the signed drill report.

    ``reports``: report blobs (bytes / str / parsed dict). ``device_pubs``: device_id -> public signing
    key (bytes, base64 or a signer .pub.json record); when given, every report must be signed by its
    device. ``expected``: the device ids that should have reported (enables the ``missing`` count).
    The policy is checked against ``policy_signer_pub`` (default: ``signer.public_key``).
    """
    from . import sign as _sign

    outer, pinner = _split(policy_blob, "policy", MAX_POLICY_BYTES)
    _verify_sig(outer, pinner, policy_signer_pub or signer.public_key, POLICY_CONTEXT, "policy")
    policy = Policy.from_dict(pinner)
    pdigest = policy.digest()
    pubs = None
    if device_pubs is not None:
        pubs = {}
        for k, v in device_pubs.items():
            try:
                pubs[str(k)] = _decode_pub(v)
            except (ValueError, TypeError):
                raise ConfigurationError(f"device public key for {k!r} is not valid") from None
    expected_set = None if expected is None else {str(e) for e in expected}

    rows, seen, durations, device_warnings = [], set(), [], set()
    totals = {"reported": 0, "applied": 0, "failed": 0, "invalid_signature": 0, "wrong_serial": 0,
              "duplicate": 0, "malformed": 0, "unexpected": 0, "downgrade_warnings": 0}
    for item in reports:
        totals["reported"] += 1
        try:
            router, raw = _split(item, "report", MAX_REPORT_BYTES)
            dev = _check_id(raw.get("device_id"), "device_id")
        except FleetError:
            totals["malformed"] += 1
            rows.append({"device_id": None, "status": "malformed"})
            continue
        try:
            r = _validate_report(raw)
        except FleetError:
            totals["malformed"] += 1
            rows.append({"device_id": dev, "status": "malformed"})
            continue
        status = None
        if pubs is not None:
            pub = pubs.get(dev)
            try:
                if pub is None:
                    raise FleetSignatureError("bad_signature", "unknown device")
                sig_b64 = router.get("signature")
                if not isinstance(sig_b64, str) or not sig_b64:
                    raise FleetSignatureError("bad_signature", "unsigned report")
                _sign.verify(pub, canonical(raw), base64.b64decode(sig_b64, validate=True), REPORT_CONTEXT)
            except (ValueError, TypeError, PQCError):
                status = "invalid_signature"
        if status is None and (r["policy_digest"] != pdigest or r["serial"] != policy.serial
                               or r["fleet"] != policy.fleet):
            status = "wrong_serial"
        if status is None and expected_set is not None and dev not in expected_set:
            status = "unexpected"
        if status is None and dev in seen:
            status = "duplicate"
        totals[status or ("applied" if r["ok"] else "failed")] += 1
        if status is not None:
            # not counted for this policy: never copy self-reported content into the signed drill
            rows.append({"device_id": dev, "status": status})
            continue
        seen.add(dev)
        status = "applied" if r["ok"] else "failed"
        durations.append(float(r["total_ms"]))
        if r["warnings"]:
            totals["downgrade_warnings"] += 1
            if pubs is not None:
                device_warnings.update(r["warnings"])
        rows.append({"device_id": dev, "status": status, "authenticated": pubs is not None, "ok": r["ok"],
                     "error": r["error"], "previous": r["previous"], "new": r["new"], "total_ms": r["total_ms"],
                     "warnings": r["warnings"]})

    missing = sorted(expected_set - seen) if expected_set is not None else []
    for dev in missing:
        rows.append({"device_id": dev, "status": "missing"})
    totals["missing"] = len(missing) if expected_set is not None else None
    totals["expected"] = len(expected_set) if expected_set is not None else None
    base = totals["expected"] if expected_set is not None else (totals["applied"] + totals["failed"])
    totals["success_rate"] = round(totals["applied"] / base, 4) if base else None
    rows.sort(key=lambda x: (x["device_id"] is None, x["device_id"] or "", x["status"]))
    drill = {
        "format": DRILL_FORMAT, "version": VERSION, "fleet": policy.fleet, "serial": policy.serial,
        "drill": policy.drill, "policy": pinner, "policy_digest": pdigest, "generated_at": _now(now),
        "reports_authenticated": pubs is not None, "target": policy.settings(), "totals": totals,
        "durations_ms": _stats(durations),
        # from the policy itself, plus warnings of authenticated applied/failed devices (validated strings)
        "policy_warnings": sorted(set(downgrade_warnings({}, policy.settings())) | device_warnings),
        "devices": rows,
    }
    return _sign_obj("drill", drill, signer, DRILL_CONTEXT)


def verify_drill(blob, signer_pub: bytes) -> dict:
    """Verify a signed drill report and return its content. Raises FleetError."""
    outer, inner = _split(blob, "drill", MAX_DRILL_BYTES)
    _verify_sig(outer, inner, signer_pub, DRILL_CONTEXT, "drill report")
    if inner.get("format") != DRILL_FORMAT or inner.get("version") != VERSION:
        raise FleetError("malformed", "not a version 1 drill report")
    return inner


def render_html(drill: dict, signer_fingerprint: str | None = None) -> str:
    """Self-contained HTML view of a (verified) drill report. Every value is html-escaped."""
    e = lambda v: html.escape("" if v is None else str(v), quote=True)  # noqa: E731
    t = drill.get("totals", {})
    d = drill.get("durations_ms", {})
    tgt = drill.get("target", {})
    when = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(drill.get("generated_at") or 0))
    cards = "".join(f'<div class="card"><div class="n">{e(t.get(k))}</div><div>{e(k.replace("_", " "))}</div></div>'
                    for k in ("expected", "applied", "failed", "missing", "invalid_signature", "wrong_serial",
                              "duplicate", "malformed", "unexpected") if t.get(k) is not None)
    rows = []
    for r in drill.get("devices", []):
        st = r.get("status")
        nw = r.get("new") or {}
        pv = r.get("previous") or {}
        rows.append(
            f'<tr class="{e(st)}"><td>{e(r.get("device_id"))}</td><td>{e(st)}</td>'
            f'<td>{e(" / ".join(str(pv.get(k, "")) for k in ("mode", "kem", "sig")) if pv else "")}</td>'
            f'<td>{e(" / ".join(str(nw.get(k, "")) for k in ("mode", "kem", "sig")) if nw else "")}</td>'
            f'<td>{e(r.get("error"))}</td><td>{e(r.get("total_ms"))}</td>'
            f'<td>{e("; ".join(r.get("warnings") or []))}</td></tr>')
    warn = "".join(f"<li>{e(w)}</li>" for w in drill.get("policy_warnings", []))
    auth = "device signatures verified" if drill.get("reports_authenticated") else \
        "device reports NOT authenticated (no device public keys given)"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Crypto-agility drill - {e(drill.get("fleet"))}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;color:#1d2433;background:#fafbfc}}
h1{{font-size:1.4rem;margin-bottom:.2rem}} .sub{{color:#5b6475;margin-bottom:1.2rem}}
.cards{{display:flex;flex-wrap:wrap;gap:.6rem;margin:1rem 0}}
.card{{background:#fff;border:1px solid #dde1e7;border-radius:8px;padding:.6rem 1rem;min-width:7rem}}
.card .n{{font-size:1.5rem;font-weight:600}}
table{{border-collapse:collapse;width:100%;background:#fff}} th,td{{border:1px solid #dde1e7;padding:.3rem .5rem;
text-align:left;font-size:.85rem}} th{{background:#eef1f5}}
tr.failed td:nth-child(2),tr.missing td:nth-child(2){{color:#a15c00;font-weight:600}}
tr.invalid_signature td:nth-child(2),tr.wrong_serial td:nth-child(2),tr.malformed td:nth-child(2){{color:#b42318;font-weight:600}}
tr.applied td:nth-child(2){{color:#1a7f37}} .warn{{color:#b42318}} code{{font-size:.8rem}}
</style></head><body>
<h1>Crypto-agility drill: fleet {e(drill.get("fleet"))}, policy serial {e(drill.get("serial"))}</h1>
<div class="sub">Target {e(tgt.get("mode"))} / {e(tgt.get("kem"))} / {e(tgt.get("sig"))}
 &middot; drill: {e(drill.get("drill"))} &middot; generated {e(when)} &middot; {e(auth)}</div>
<div class="sub">Policy digest <code>{e(drill.get("policy_digest"))}</code>
{f'&middot; signed by <code>{e(signer_fingerprint)}</code>' if signer_fingerprint else ''}</div>
<div class="cards">{cards}<div class="card"><div class="n">{e(t.get("success_rate"))}</div><div>success rate</div></div></div>
<p>Apply + self-test time (ms): median {e(d.get("median"))}, p95 {e(d.get("p95"))}, max {e(d.get("max"))}
 over {e(d.get("count"))} devices.</p>
{f'<ul class="warn">{warn}</ul>' if warn else ''}
<table><thead><tr><th>device</th><th>status</th><th>previous</th><th>new</th><th>error</th><th>ms</th>
<th>warnings</th></tr></thead><tbody>
{"".join(rows)}
</tbody></table>
<p class="sub">pq-secure-channel fleet drill (prototype, not externally reviewed). Verify with
<code>pqchannel fleet verify-drill</code>.</p>
</body></html>
"""


# --------------------------------------------------------------------------- simulation
@dataclass
class Simulation:
    reports: list            # signed report blobs
    device_pubs: dict        # device_id -> base64 public signing key
    expected: list           # all simulated device ids
    agents: list = field(default_factory=list, repr=False)


def simulate(policy_blob, signer_pub: bytes, n_devices: int, failure_rate: float = 0.0, seed: int | None = None,
             *, drop_rate: float = 0.0, state_dir=None, now: int | None = None, device_sig_mode: str = "hybrid",
             prefix: str = "dev") -> Simulation:
    """Spin up ``n_devices`` in-process DeviceAgents with temporary state, apply the policy, collect
    signed reports. ``failure_rate``: fraction of devices with an injected self-test failure;
    ``drop_rate``: fraction whose report is lost (shows up as ``missing``). For demos and tests."""
    from . import sign as _sign

    if not 0 <= failure_rate <= 1 or not 0 <= drop_rate <= 1 or n_devices < 0:
        raise ConfigurationError("rates must be within [0, 1] and n_devices >= 0")
    p = parse_policy(policy_blob)
    rng = random.Random(seed)
    tmp = None
    if state_dir is None:
        tmp = tempfile.TemporaryDirectory(prefix="pqchannel-fleet-")
        state_dir = tmp.name
    out = Simulation([], {}, [])
    width = max(4, len(str(n_devices)))
    try:
        for i in range(n_devices):
            dev = f"{prefix}-{i + 1:0{width}d}"
            keys = _sign.generate_keypair(mode=device_sig_mode)
            fail = (rng.choice([n for n, _ in SELF_TEST_CHECKS]),) if rng.random() < failure_rate else ()
            agent = DeviceAgent(dev, Path(state_dir) / f"{dev}.state.json", signer_pub, keys.private_key,
                                fleet=p.fleet, fail_checks=fail)
            agent.apply(policy_blob, now=now)
            out.expected.append(dev)
            out.device_pubs[dev] = _b64(keys.public_key)
            out.agents.append(agent)
            if rng.random() >= drop_rate:
                out.reports.append(agent.last_report_blob)
    finally:
        if tmp is not None:
            tmp.cleanup()
    return out


__all__ = ["Policy", "make_policy", "parse_policy", "verify_policy", "downgrade_warnings", "self_test",
           "DeviceAgent", "DeviceReport", "aggregate", "verify_drill", "render_html", "simulate", "Simulation",
           "FleetError", "FleetSignatureError", "canonical", "digest"]
