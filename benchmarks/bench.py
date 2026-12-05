"""
Micro-benchmarks for every supported scheme. Prints a Markdown table.

    python benchmarks/bench.py            # ~10 s
    python benchmarks/bench.py --quick
"""
from __future__ import annotations

import argparse
import os
import platform
import statistics
import time

import cryptography

from pqchannel import _schemes as S
from pqchannel import envelope, kem, sign


def timeit(fn, n):
    samples = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1e6)
    return statistics.median(samples)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    n = 30 if ap.parse_args().quick else 200
    msg = os.urandom(1024)

    print(f"Environment: Python {platform.python_version()}, cryptography {cryptography.__version__}, "
          f"{platform.machine()}, {platform.system()}; median of {n} runs, microseconds\n")
    print("| KEM scheme | keygen | encapsulate | decapsulate | envelope seal 1 KiB | envelope open 1 KiB |")
    print("|---|---:|---:|---:|---:|---:|")
    for s in S.KEM_SCHEMES.values():
        if s.legacy:
            continue
        mode, param = s.mode, s.mlkem or "ML-KEM-768"
        kp = kem.generate_keypair(mode=mode, param=param)
        ct, _ = kem.encapsulate(kp.public_key)
        sealed = envelope.seal(kp.public_key, msg)
        r = [timeit(lambda: kem.generate_keypair(mode=mode, param=param), n),
             timeit(lambda: kem.encapsulate(kp.public_key), n),
             timeit(lambda: kem.decapsulate(kp.private_key, ct), n),
             timeit(lambda: envelope.seal(kp.public_key, msg), n),
             timeit(lambda: envelope.open(kp.private_key, sealed), n)]
        print(f"| {s.name} | " + " | ".join(f"{x:,.0f}" for x in r) + " |")

    print("\n| Signature scheme | keygen | sign 1 KiB | verify 1 KiB |")
    print("|---|---:|---:|---:|")
    for s in S.SIG_SCHEMES.values():
        mode, param = s.mode, s.mldsa or "ML-DSA-65"
        kp = sign.generate_keypair(mode=mode, param=param)
        sig = sign.sign(kp.private_key, msg)
        r = [timeit(lambda: sign.generate_keypair(mode=mode, param=param), n),
             timeit(lambda: sign.sign(kp.private_key, msg), n),
             timeit(lambda: sign.verify(kp.public_key, msg, sig), n)]
        print(f"| {s.name} | " + " | ".join(f"{x:,.0f}" for x in r) + " |")


if __name__ == "__main__":
    main()
