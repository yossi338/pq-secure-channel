"""
Benchmark targets: a shim (bench/mcu/shims/*.c, contract in rt/bench_shim.h) plus the library
sources it exercises, compile-time configuration and an optional independent correctness check.

To add a target (e.g. the pqchannel-c device SDK): write a shim with one no-argument op per
measured API call and the outputs to compare, then add a factory below and list it in TARGETS.
"""
from __future__ import annotations

from pathlib import Path
from typing import Callable

from build import BENCH, MCU, Target
from fetch_deps import DEPS, fetch

REPO = BENCH.parent
MLKEM_COMMIT = DEPS["mlkem-native"][1]

# Inputs fixed in shims/mlkem768.c
_MLKEM_SEED = bytes(range(64))


def _mlkem_target(name: str, description: str, extra: dict | None = None) -> Target:
    root = fetch("mlkem-native") / "mlkem"
    return Target(
        name=name, description=description, shim=MCU / "shims" / "mlkem768.c",
        sources=[root / "mlkem_native.c"], include_dirs=[root],
        defines={"MLK_CONFIG_PARAMETER_SET": "768", "MLK_CONFIG_NO_RANDOMIZED_API": None, **(extra or {})},
        library_label="mlkem-native")


def mlkem768() -> Target:
    return _mlkem_target("mlkem768", f"mlkem-native {MLKEM_COMMIT[:12]} (v2.1.0) ML-KEM-768, portable C, "
                                     "default config (4-way batched Keccak for matrix generation)")


def mlkem768_serial() -> Target:
    return _mlkem_target("mlkem768-serial", f"mlkem-native {MLKEM_COMMIT[:12]} (v2.1.0) ML-KEM-768, portable C, "
                                            "MLK_CONFIG_SERIAL_FIPS202_ONLY (one Keccak state at a time)",
                         {"MLK_CONFIG_SERIAL_FIPS202_ONLY": None})


def check_mlkem768(outs: dict[str, bytes]) -> dict:
    """Independent check against OpenSSL (via pyca/cryptography): the public key derived from the
    same 64-byte seed must match, and OpenSSL must decapsulate the C ciphertext to the same
    shared secret."""
    from cryptography.hazmat.primitives.asymmetric import mlkem
    sk = mlkem.MLKEM768PrivateKey.from_seed_bytes(_MLKEM_SEED)
    pk_ok = sk.public_key().public_bytes_raw() == outs["pk"]
    ss = sk.decapsulate(outs["ct"])
    return {"reference": "OpenSSL ML-KEM-768 via pyca/cryptography",
            "public_key_matches": pk_ok, "shared_secret_matches": ss == outs["ss_enc"] == outs["ss_dec"],
            "ok": pk_ok and ss == outs["ss_enc"] == outs["ss_dec"]}


def harness_selftest() -> Target:
    return Target(name="harness-selftest", description="Harness self-test: ops with known instruction count / stack",
                  shim=MCU / "shims" / "harness_selftest.c", sources=[], library_label="selftest")


# op -> (metric, min, max): checked on every emulated build of the target
EXPECT = {
    "harness-selftest": {
        "nop_1000": ("instructions", 1000, 1004),     # 1000 NOPs + return (+ prologue if any)
        "stack_4096": ("stack_bytes", 4096, 4096 + 64),
    },
}


# Part B hook: the C device SDK. Enabled automatically once c/include/pqchannel.h and the shim exist.
def pqchannel_c() -> Target | None:
    inc = REPO / "c" / "include"
    shim = MCU / "shims" / "pqchannel_c.c"
    if not (inc / "pqchannel.h").exists() or not shim.exists():
        return None
    srcs = sorted((REPO / "c" / "src").rglob("*.c"))
    return Target(name="pqchannel-c", description="pqchannel-c device SDK (session v1)", shim=shim,
                  sources=srcs, include_dirs=[inc, REPO / "c" / "src"], library_label="pqchannel-c")


TARGETS: dict[str, tuple[Callable[[], Target | None], Callable[[dict], dict] | None]] = {
    "harness-selftest": (harness_selftest, None),
    "mlkem768": (mlkem768, check_mlkem768),
    "mlkem768-serial": (mlkem768_serial, check_mlkem768),
    "pqchannel-c": (pqchannel_c, None),
}
QUICK_TARGETS = ["harness-selftest", "mlkem768"]
