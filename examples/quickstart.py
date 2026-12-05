"""
Quick start: post-quantum key encapsulation, signatures and envelope encryption.

    pip install pq-secure-channel     (core only: no web dependencies)
    python examples/quickstart.py
    PQC_MODE=pq   python examples/quickstart.py      # same code, post-quantum only
    PQC_MODE=off  python examples/quickstart.py      # same code, classical only (PQ bypassed)
"""
from pqchannel import envelope, info, kem, sign

print("settings:", info.current_settings())

# 1. Key encapsulation: agree on a shared secret with the owner of a public key.
alice = kem.generate_keypair()
ciphertext, secret_bob = kem.encapsulate(alice.public_key)        # Bob's side
secret_alice = kem.decapsulate(alice.private_key, ciphertext)      # Alice's side
assert secret_alice == secret_bob
print(f"KEM       {alice.scheme:<22} public key {len(alice.public_key)} B, ciphertext {len(ciphertext)} B")

# 2. Digital signature.
signer = sign.generate_keypair()
signature = sign.sign(signer.private_key, b"approve order ORD-00001", context=b"orders-v1")
sign.verify(signer.public_key, b"approve order ORD-00001", signature, context=b"orders-v1")
print(f"Signature {signer.scheme:<22} public key {len(signer.public_key)} B, signature {len(signature)} B")

# 3. Envelope encryption: encrypt data to someone's public key.
sealed = envelope.seal(alice.public_key, b"customer record 000000018", aad=b"record-1001")
assert envelope.open(alice.private_key, sealed, aad=b"record-1001") == b"customer record 000000018"
print(f"Envelope  {len(sealed)} B for a 21-byte message")

# 4. Errors are explicit.
try:
    sign.verify(signer.public_key, b"approve order ORD-99999", signature, context=b"orders-v1")
except sign.InvalidSignatureError as exc:
    print("tampered message rejected:", exc)
print("OK")
