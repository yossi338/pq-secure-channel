"""
Generates everything the demo needs:

* A legitimate CA + TLS certificate for the PQ gateway.
* An ATTACKER CA + TLS certificate for the MITM proxy. The demo client is
  configured to trust it - this simulates "TLS is broken": a compromised or
  rogue CA, a TLS-inspection box, a stolen TLS key, a terminating load balancer.
* The server's post-quantum identity (Ed25519 + ML-DSA-65) and an attacker identity.

    python -m demo.pki --out demo/out
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from pqchannel import IdentityKey, save_identity
from pqchannel.ohttp import KeyBundle, KeyRing
from pqchannel.signers import LocalSigner

SANS = ["localhost", "127.0.0.1", "pq-gateway", "pq-gateway2", "mitm"]


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _write_key(key, path: Path) -> None:
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    path.chmod(0o600)


def make_ca(cn: str):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(cn))
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def make_leaf(ca_key, ca_cert, cn: str, sans: list[str]):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    alt = []
    for s in sans:
        try:
            alt.append(x509.IPAddress(ipaddress.ip_address(s)))
        except ValueError:
            alt.append(x509.DNSName(s))
    cert = (
        x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(ca_cert.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName(alt), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def generate(out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    pem = serialization.Encoding.PEM

    legit_key, legit_ca = make_ca("Legit Corp Root CA (demo)")
    (out / "legit-ca.pem").write_bytes(legit_ca.public_bytes(pem))
    k, c = make_leaf(legit_key, legit_ca, "pq-gateway", SANS)
    (out / "gateway.crt").write_bytes(c.public_bytes(pem))
    _write_key(k, out / "gateway.key")

    evil_key, evil_ca = make_ca("Attacker Root CA (demo)")
    (out / "attacker-ca.pem").write_bytes(evil_ca.public_bytes(pem))
    k, c = make_leaf(evil_key, evil_ca, "pq-gateway", SANS)
    (out / "mitm.crt").write_bytes(c.public_bytes(pem))
    _write_key(k, out / "mitm.key")

    server_id = IdentityKey.generate()
    save_identity(server_id, out / "server_identity.json")
    save_identity(IdentityKey.generate(), out / "attacker_identity.json")
    fp = server_id.public().fingerprint()
    (out / "server_fingerprint.txt").write_text(fp + "\n")

    # PQC-2: the long-term signer signs the gateway's short-lived X-Wing key bundle. In production the
    # signer stays offline / in an HSM; the gateway only ever gets gateway_keys.json + gateway_bundle.bin.
    signer = LocalSigner.generate()
    ring = KeyRing()
    ring.rotate()
    ring.save(out / "gateway_keys.json")
    (out / "gateway_bundle.bin").write_bytes(KeyBundle.create([k.config for k in ring.active()], signer).encode())
    (out / "signer_fingerprint.txt").write_text(signer.fingerprint() + "\n")
    evil_ring = KeyRing()
    evil_ring.rotate()  # the attacker's own keys, signed by the attacker's own signer
    evil_ring.save(out / "attacker_keys.json")
    (out / "attacker_bundle.bin").write_bytes(
        KeyBundle.create([k.config for k in evil_ring.active()], LocalSigner.generate()).encode())
    return {"fingerprint": fp, "signer_fingerprint": signer.fingerprint()}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="demo/out")
    a = ap.parse_args()
    info = generate(Path(a.out))
    print(f"PKI + identities written to {a.out}; server fingerprint {info['fingerprint']}")
