"""
Run every benchmark and regenerate the results.

    python bench/run_all.py            # full run (a few minutes)
    python bench/run_all.py --quick    # CI smoke run (< 1 min): shorter budgets, one C target, -O2 only

Writes bench/results/python.json, bench/results/mcu.json and bench/RESULTS.md. Exits non-zero if
any correctness check fails (emulated vs host outputs, independent reference check, instruction
counter self-test, op return codes). In --quick mode results go to bench/results/quick/ so that
committed full results are not overwritten.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "mcu"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--skip-python", action="store_true")
    ap.add_argument("--skip-mcu", action="store_true")
    a = ap.parse_args()
    t0 = time.perf_counter()
    res_dir = HERE / "results" / ("quick" if a.quick else "")
    res_dir.mkdir(parents=True, exist_ok=True)
    py_json, mcu_json = res_dir / "python.json", res_dir / "mcu.json"
    q = ["--quick"] if a.quick else []
    failed: list[str] = []

    if not a.skip_python:
        # separate process: keeps the Python timings free of emulator / build state
        r = subprocess.run([sys.executable, str(HERE / "python_bench.py"), "--out", str(py_json)] + q)
        if r.returncode:
            failed.append("python_bench.py failed")
    if not a.skip_mcu:
        import run_mcu
        result = run_mcu.main(q + ["--out", str(mcu_json)])
        failed += run_mcu.failures(result)

    import json

    import report
    load = lambda p: json.loads(p.read_text()) if p.exists() else None  # noqa: E731
    out_md = res_dir / "RESULTS.md" if a.quick else HERE / "RESULTS.md"
    out_md.write_text(report.render(load(py_json), load(mcu_json)))
    print(f"wrote {out_md} in {time.perf_counter() - t0:.0f} s", file=sys.stderr)
    for f in failed:
        print("FAIL:", f, file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
