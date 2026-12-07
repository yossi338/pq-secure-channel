# Key management, rotation and HSM/KMS integration (PQC-2)

## The two kinds of keys

| Key | Algorithm | Lifetime | Where it lives | Used for |
|---|---|---|---|---|
| **Signer** (root of trust) | Ed25519 + ML-DSA-65 | years | offline, HSM or KMS | signing key bundles, once per rotation |
| **Gateway HPKE keys** | X-Wing (X25519 + ML-KEM-768) | hours to days | gateway (file / secret mount) | decrypting requests |
| Client keys (optional) | Ed25519 + ML-DSA-65 | months | client secret store | client authentication |

The important property: **the gateway never needs the signer private key.** A stolen gateway can
decrypt traffic only while its current HPKE keys are valid, and cannot mint keys that clients trust.

## Rotation

```bash
# once: create the signer (on an offline machine, or skip this and use an HSM, below)
pqchannel signer-keygen --out signer.json        # prints the fingerprint clients pin

# every day (cron / pipeline): new X-Wing key + new signed bundle
pqchannel ohttp-rotate --signer signer.json --keyring gateway_keys.json --out gateway_bundle.bin \
    --lifetime 86400 --grace 3600
```

Copy `gateway_keys.json` (mode 0600) and `gateway_bundle.bin` to the gateway. It reloads both when
they change; no restart. Previous keys stay valid until they expire plus the grace period, so clients
holding the previous bundle keep working; a client that hits a removed key gets `422`, refetches the
bundle and retries safely (same request id).

Recommended lifetimes: HPKE keys 1 day (bounds request-side exposure if a gateway leaks), bundle =
key lifetime, signer 1–2 years with a planned re-pin (see "Signer rotation").

## Where the signer lives

All three options produce the same standard pqchannel signatures; clients do not know the difference.

1. **File** (`--signer signer.json`): dev and POC only. Written with mode 0600; loading refuses a file
   readable by group/others.
2. **Secret manager / environment** (`--signer-env PQC_SIGNER_KEY`): the base64 key comes from an env
   var or from the file named in `PQC_SIGNER_KEY_FILE` (Kubernetes secret, Vault agent, cloud secret
   manager mount). Keeps keys out of the repo and the image.
3. **HSM / KMS** (`--signer-cmd "..." --signer-pub signer.pub.json`): pqchannel runs your command, sends
   the message to sign on stdin (the context, base64, in `PQC_SIGN_CONTEXT`) and reads the base64
   pqchannel signature from stdout. **Every returned signature is verified against `--signer-pub`
   before use**, so a broken or hostile helper cannot publish a bundle clients would reject or that
   is signed by another key.

The helper builds the hybrid signature from the two HSM operations:

```
m   = "pqchannel composite signature v1\0" || 0x32 || len(ctx) || ctx || message
sig = "PQ" 0x01 0x06 0x32 || Ed25519_sign(m) || ML-DSA-65_sign(m)        (empty ML-DSA context)
```

What to check with the vendor before choosing an HSM/KMS:
* **ML-DSA-65 support** (PKCS#11 v3.2 defines ML-DSA mechanisms; vendor firmware support varies) and
  whether *pure* ML-DSA with an empty context is available.
* **Ed25519 support** (PKCS#11 `CKM_EDDSA`).
* Cloud KMS: AWS KMS added ML-DSA signing in 2025 (see `docs/reviews/prior_art.md` [S22]); check
  Ed25519 availability in the same service, or keep the Ed25519 half in a second key store.
* FIPS 140-3 validation status of the module *with* the PQ mechanisms enabled.

If the HSM supports only one of the two algorithms, the hybrid scheme still needs both halves: keep the
other half in a second protected store, never on the gateway.

A ready-to-adapt helper skeleton for PKCS#11 is in [`scripts/hsm_sign_example.py`](../scripts/hsm_sign_example.py).
It is an outline: it has not been run against real HSM hardware.

## Signer rotation (re-pinning)

Clients pin the signer fingerprint. To replace the signer: distribute the *new* fingerprint to clients
as an additional accepted pin first (configuration change), switch bundle signing to the new signer,
then remove the old pin. pqchannel clients currently take one pin; accepting a list is a small change
noted in the roadmap.

## Client keys

```bash
pqchannel client-keygen --out billing.json                       # on the client side
pqchannel clients-add --clients clients.json --id billing \
    --pub billing.pub.json --allow-prefix /api/orders/          # on the gateway side
pqchannel ohttp-serve ... --clients clients.json            # signed requests only (default)
```

With a client registry the gateway refuses unsigned requests unless started with `--allow-unsigned`
(anonymous requests then get only the gateway-wide path limits, not the per-client ones).

Revoking a client = removing its entry and restarting/reloading the gateway.
