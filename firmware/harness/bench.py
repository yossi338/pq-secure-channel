"""Run fw/bench_main.c under QEMU mps2-an386 with the insncount plugin and print a markdown table.
    python3 -I harness/bench.py build/m4/bench.elf
"""
import subprocess
import sys
import tempfile
from pathlib import Path

elf = sys.argv[1]
root = Path(__file__).resolve().parent.parent
syms = {l.split()[2]: int(l.split()[0], 16) for l in subprocess.run(
    ["arm-none-eabi-nm", elf], capture_output=True, text=True, check=True).stdout.splitlines() if len(l.split()) == 3}
out = Path(tempfile.mkdtemp()) / "insns.txt"
plugin = root / "tools/qemu-plugin/libinsncount.so"
cmd = ["qemu-system-arm", "-M", "mps2-an386", "-nographic", "-monitor", "none", "-serial", "none",
       "-semihosting-config", "enable=on,target=native", "-kernel", elf,
       "-plugin", f"{plugin},start={syms['bench_start']:#x},stop={syms['bench_stop']:#x},out={out}"]
r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
lines = [l for l in r.stdout.splitlines() if l.startswith("BENCH")]
counts = [l for l in out.read_text().splitlines() if not l.startswith("total")]
print(f"| operation | instructions (QEMU, Cortex-M4 Thumb-2) | stack high-water (bytes) | ms @ 64 MHz if CPI=1 |")
print("|---|---:|---:|---:|")
for l, c in zip(lines, counts):
    name = l[6:].split(" stack=")[0].strip()
    stack = l.split("stack=")[1].split()[0]
    print(f"| {name} | {int(c):,} | {int(stack):,} | {int(c) / 64e3:.1f} |")
for l in r.stdout.splitlines():
    if not l.startswith("BENCH"):
        print("\n" + l)
