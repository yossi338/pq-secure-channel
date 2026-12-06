"""
Emulated-microcontroller and host-native benchmarks of C targets (see targets.py).

    python bench/mcu/run_mcu.py [--quick] [--targets mlkem768,...] [--out bench/results/mcu.json]

For each target: build host-native (gcc -O2 -march=native) and for each arch x profile with zig cc;
run every op once in the emulator (instructions, peak stack, return code), compare all outputs
byte for byte with the host build, run the target's independent check, cross-check the fast
instruction counter against Unicorn's per-instruction hook, and time the ops natively on the host.
"""
from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build  # noqa: E402
import harness  # noqa: E402
from targets import EXPECT, PROFILE_TARGETS, QUICK_TARGETS, TARGETS  # noqa: E402

M4_CPI = 1.3                        # stated assumption for the rough Cortex-M4 time estimate
M4_CLOCKS_MHZ = (64, 168)


def _version(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip().splitlines()[0]
    except Exception:  # noqa: BLE001
        return "unknown"


def environment() -> dict:
    import unicorn
    return {"zig": _version([sys.executable, "-m", "ziglang", "version"]),
            "host_cc": _version([build.host_cc(), "--version"]),
            "unicorn": unicorn.__version__, "python": platform.python_version(),
            "host_cpu": _cpu_model(), "machine": platform.machine(),
            "m4_time_estimate": f"instructions x {M4_CPI} cycles/instruction (assumed), at "
                                + " / ".join(f"{c} MHz" for c in M4_CLOCKS_MHZ)}


def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def run_target(name: str, arches: list[str], profiles: list[str], host_ms: float, self_test: bool) -> dict | None:
    factory, check = TARGETS[name]
    t = factory()
    if t is None:
        return None
    print(f"[mcu] {name}: host build", file=sys.stderr)
    exe = build.build_host(t, "O2")
    host = json.loads(subprocess.run([str(exe), "verify"], capture_output=True, text=True, check=True).stdout)
    host_outs = {k: bytes.fromhex(v) for k, v in host["outs"].items()}
    host_ok = all(rc == 0 for rc in host["ops"].values())
    timing = json.loads(subprocess.run([str(exe), "time", str(host_ms)], capture_output=True, text=True,
                                       check=True).stdout)
    res = {"description": t.description, "defines": t.defines, "host": {
        "build": "host cc -O2 -march=native", "ops_ok": host_ok, "timing": timing}, "builds": []}
    if check:
        res["independent_check"] = check(host_outs)
    for arch in arches:
        for prof in profiles:
            print(f"[mcu] {name}: {arch} {prof}", file=sys.stderr)
            t0 = time.perf_counter()
            img = build.build_mcu(t, arch, prof)
            t1 = time.perf_counter()
            ops, outs = harness.run_shim(img.elf, arch)
            t2 = time.perf_counter()
            mismatched = sorted(k for k in host_outs if outs.get(k) != host_outs[k])
            entry = {"arch": arch, "arch_description": harness.ARCHES[arch]["description"], "profile": prof,
                     "cflags": harness.ARCHES[arch]["zig"] + build.PROFILES[prof],
                     "sizes": build.image_sizes(img),
                     "outputs_match_host": not mismatched, "mismatched_outputs": mismatched,
                     "build_s": round(t1 - t0, 2), "emulate_s": round(t2 - t1, 2), "ops": []}
            for op in ops:
                if op.flags & 1:            # BENCH_SETUP
                    if op.ret != 0:
                        entry["setup_failed"] = op.name
                    continue
                o = {"op": op.name, "ret": op.ret, "instructions": op.instructions, "stack_bytes": op.stack_bytes}
                if arch == "cortex-m4":
                    o["it_conditional_instructions"] = op.it_conditional
                    cyc = op.instructions * M4_CPI
                    o["rough_estimate"] = {"cycles": round(cyc),
                                           **{f"ms_at_{mhz}MHz": round(cyc / (mhz * 1e3), 2) for mhz in M4_CLOCKS_MHZ}}
                entry["ops"].append(o)
            exp = EXPECT.get(name, {})
            if exp:
                entry["expectations"] = []
                for o in entry["ops"]:
                    if o["op"] in exp:
                        metric, lo, hi = exp[o["op"]]
                        entry["expectations"].append({"op": o["op"], "metric": metric, "value": o[metric],
                                                      "expected": [lo, hi], "ok": lo <= o[metric] <= hi})
            if prof == profiles[0] and name in PROFILE_TARGETS:
                print(f"[mcu] {name}: {arch} per-function profile", file=sys.stderr)
                entry["function_profile"] = harness.profile_shim(img.elf, arch)
            if self_test and prof == profiles[0]:
                print(f"[mcu] {name}: {arch} counter self-test", file=sys.stderr)
                entry["counter_self_test"] = harness.self_test(img.elf, arch)
            res["builds"].append(entry)
    return res


def main(argv: list[str] | None = None) -> dict:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="one target, O2 only, short host timing")
    ap.add_argument("--targets", default=None, help="comma-separated (default: all available)")
    ap.add_argument("--arches", default="cortex-m4,rv32imc")
    ap.add_argument("--profiles", default=None, help="comma-separated of O2,Os,O3 (default O2,Os)")
    ap.add_argument("--no-self-test", action="store_true")
    ap.add_argument("--out", default=str(build.BENCH / "results" / "mcu.json"))
    a = ap.parse_args(argv)
    names = a.targets.split(",") if a.targets else (QUICK_TARGETS if a.quick else list(TARGETS))
    profiles = a.profiles.split(",") if a.profiles else (["O2"] if a.quick else ["O2", "Os"])
    out = {"environment": environment(), "quick": a.quick, "targets": {}}
    for n in names:
        r = run_target(n, a.arches.split(","), profiles, 50 if a.quick else 200, not a.no_self_test)
        if r is not None:
            out["targets"][n] = r
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=2) + "\n")
    print(f"[mcu] wrote {a.out}", file=sys.stderr)
    return out


def failures(result: dict) -> list[str]:
    """Correctness failures in a run_mcu result (empty list = all checks passed)."""
    bad = []
    for name, t in result["targets"].items():
        if not t["host"]["ops_ok"]:
            bad.append(f"{name}: host op failed")
        if not t.get("independent_check", {"ok": True})["ok"]:
            bad.append(f"{name}: independent check failed")
        for b in t["builds"]:
            tag = f"{name} {b['arch']} {b['profile']}"
            if not b["outputs_match_host"]:
                bad.append(f"{tag}: outputs differ from host: {b['mismatched_outputs']}")
            if b.get("setup_failed") or any(o["ret"] != 0 for o in b["ops"]):
                bad.append(f"{tag}: an op returned non-zero")
            for x in b.get("expectations", []):
                if not x["ok"]:
                    bad.append(f"{tag}: {x['op']} {x['metric']} = {x['value']}, expected {x['expected']}")
            if "counter_self_test" in b and not b["counter_self_test"]["ok"]:
                bad.append(f"{tag}: instruction counter self-test failed")
    return bad


if __name__ == "__main__":
    r = main()
    f = failures(r)
    for x in f:
        print("FAIL:", x, file=sys.stderr)
    sys.exit(1 if f else 0)
