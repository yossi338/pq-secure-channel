"""
Known-answer tests against official vectors.

* ML-KEM (FIPS 203) and ML-DSA (FIPS 204): NIST ACVP vectors (subset for the parameter sets
  pqchannel uses), stored in tests/kat/ with their source URL.
* X25519 (RFC 7748 §6.1) and Ed25519 (RFC 8032 §7.1, test 2).

Coverage notes (honest limits of the underlying library API):
* ML-KEM encapsulation KATs need a caller-supplied randomness `m`; the library only exposes
  randomized encapsulation, so encapsulation is covered by round-trip tests instead.
* ML-KEM decapsulation KATs supply an expanded decapsulation key; the library only imports the
  64-byte seed form, so decapsulation correctness follows from keyGen KAT + round-trips.
* ML-DSA signing KATs (deterministic variant) are not exposed; verification KATs are run.
"""
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519

from pqchannel import kem as pq_kem
from pqchannel import _schemes as S

KAT = Path(__file__).parent / "kat"
MLKEM = {"ML-KEM-768": (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey),
         "ML-KEM-1024": (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey)}
MLDSA = {"ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
         "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey)}


def cases(name):
    data = json.loads((KAT / name).read_text())
    return [pytest.param(g["parameterSet"], t, id=f"{g['parameterSet']}-tc{t['tcId']}")
            for g in data["testGroups"] for t in g["tests"]]


@pytest.mark.parametrize("pset,t", cases("ml_kem_keygen.json"))
def test_mlkem_keygen(pset, t):
    priv = MLKEM[pset][0].from_seed_bytes(bytes.fromhex(t["d"] + t["z"]))
    assert priv.public_key().public_bytes_raw() == bytes.fromhex(t["ek"])


@pytest.mark.parametrize("pset,t", cases("ml_kem_keygen.json"))
def test_mlkem_keygen_through_pqchannel_api(pset, t):
    """The pqchannel private-key format (header || d || z) reproduces the NIST public key."""
    scheme_id = 0x02 if pset == "ML-KEM-768" else 0x03
    priv = S.header(S.KIND_KEM_PRIVATE, scheme_id) + bytes.fromhex(t["d"] + t["z"])
    assert pq_kem.public_key_from_private(priv)[S.HEADER_LEN:] == bytes.fromhex(t["ek"])


@pytest.mark.parametrize("pset,t", cases("ml_kem_ek_check.json"))
def test_mlkem_encapsulation_key_check(pset, t):
    try:
        MLKEM[pset][1].from_public_bytes(bytes.fromhex(t["ek"]))
        accepted = True
    except ValueError:
        accepted = False
    assert accepted == t["testPassed"], t["reason"]


@pytest.mark.parametrize("pset,t", cases("ml_dsa_keygen.json"))
def test_mldsa_keygen(pset, t):
    priv = MLDSA[pset][0].from_seed_bytes(bytes.fromhex(t["seed"]))
    assert priv.public_key().public_bytes_raw() == bytes.fromhex(t["pk"])


@pytest.mark.parametrize("pset,t", cases("ml_dsa_sigver.json"))
def test_mldsa_sigver(pset, t):
    pub = MLDSA[pset][1].from_public_bytes(bytes.fromhex(t["pk"]))
    try:
        pub.verify(bytes.fromhex(t["signature"]), bytes.fromhex(t["message"]), bytes.fromhex(t["context"]) or None)
        ok = True
    except (InvalidSignature, ValueError):
        ok = False
    assert ok == t["testPassed"], t["reason"]


def test_x25519_rfc7748():
    alice = x25519.X25519PrivateKey.from_private_bytes(
        bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
    bob_pub = x25519.X25519PublicKey.from_public_bytes(
        bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"))
    assert alice.public_key().public_bytes_raw().hex() == \
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    assert alice.exchange(bob_pub).hex() == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"


def test_ed25519_rfc8032_test2():
    sk = ed25519.Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"))
    assert sk.public_key().public_bytes_raw().hex() == \
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    assert sk.sign(bytes.fromhex("72")).hex() == (
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
