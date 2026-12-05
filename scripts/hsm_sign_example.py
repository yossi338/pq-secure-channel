#!/usr/bin/env python3
"""
OUTLINE of an HSM signing helper for `pqchannel ohttp-rotate --signer-cmd`. NOT TESTED ON HARDWARE.

Contract (see docs/KEY_MANAGEMENT.md):
  stdin                 the message to sign (bytes)
  env PQC_SIGN_CONTEXT  base64 of the signature context
  stdout                base64 of the pqchannel hybrid signature (scheme 0x32, Ed25519 + ML-DSA-65)

pqchannel verifies the output against the configured public key before using it, so mistakes here
fail closed. Adapt the two `hsm_*` functions to your HSM / KMS SDK (PKCS#11 via python-pkcs11, AWS KMS
via boto3, ...). Mechanism names depend on the vendor; check ML-DSA support first.
"""
import base64
import os
import sys

LABEL = b"pqchannel composite signature v1\x00"
SCHEME_ED25519_MLDSA65 = 0x32


def hsm_sign_ed25519(message: bytes) -> bytes:  # 64 bytes
    raise NotImplementedError("e.g. PKCS#11 CKM_EDDSA with the 'pqc-signer-ed25519' key")


def hsm_sign_mldsa65(message: bytes) -> bytes:  # 3309 bytes, pure ML-DSA, empty context
    raise NotImplementedError("e.g. PKCS#11 v3.2 ML-DSA mechanism, or a KMS ML_DSA_65 key")


def main() -> None:
    message = sys.stdin.buffer.read()
    context = base64.b64decode(os.environ.get("PQC_SIGN_CONTEXT", ""))
    m = LABEL + bytes([SCHEME_ED25519_MLDSA65, len(context)]) + context + message
    sig = b"PQ\x01\x06" + bytes([SCHEME_ED25519_MLDSA65]) + hsm_sign_ed25519(m) + hsm_sign_mldsa65(m)
    sys.stdout.write(base64.b64encode(sig).decode())


if __name__ == "__main__":
    main()
