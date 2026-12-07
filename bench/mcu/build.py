"""
Builds benchmark images with zig cc (Cortex-M4 / RV32IMC, freestanding) and host-native runners
with the system C compiler, and extracts code / static-RAM sizes from the results.

Each target compiles to separate object files (library sources, the shim, the runtime) so that the
linker map attributes every byte of the linked image to its object and function
(-ffunction-sections / -fdata-sections + --gc-sections: only code reachable from the shim's op table
is kept, which is what a firmware image that calls the same APIs would contain).
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from elftools.elf.elffile import ELFFile

from harness import ARCHES

BENCH = Path(__file__).resolve().parents[1]
MCU = BENCH / "mcu"
RT = MCU / "rt"
BUILD = BENCH / ".build"

PROFILES = {"O2": ["-O2"], "Os": ["-Os"], "O3": ["-O3"]}
COMMON = ["-std=c99", "-fomit-frame-pointer", "-ffunction-sections", "-fdata-sections", "-fno-common",
          "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-g0", "-Wall", "-Wno-unused-function"]


@dataclass
class Target:
    name: str
    description: str
    shim: Path
    sources: list[Path]                       # library sources: their code is "library" in size reports
    include_dirs: list[Path] = field(default_factory=list)
    defines: dict[str, str | None] = field(default_factory=dict)
    library_label: str = "library"
    source_groups: dict[Path, str] = field(default_factory=dict)   # per-source size group (default library_label)
    cflags: list[str] = field(default_factory=list)                 # extra flags, MCU and host builds
    mcu_cflags: list[str] = field(default_factory=list)             # extra flags, MCU builds only
    prepare: object = None                                          # callable() run before building (e.g. generate headers)


def zig_cc() -> list[str]:
    return [sys.executable, "-m", "ziglang", "cc"]


def host_cc() -> str:
    return os.environ.get("CC") or shutil.which("gcc") or shutil.which("cc") or "cc"


def _defs(t: Target) -> list[str]:
    return [f"-D{k}" if v is None else f"-D{k}={v}" for k, v in t.defines.items()]


def _run(cmd: list[str], cwd: Path | None = None) -> None:
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"build failed: {' '.join(map(str, cmd))}\n{p.stdout}{p.stderr}")


def _obj_name(src: Path) -> str:
    h = hashlib.sha1(str(src).encode()).hexdigest()[:8]
    return f"{src.stem}-{h}.o"


@dataclass
class Image:
    target: str
    arch: str
    profile: str
    elf: Path
    map: Path
    objects: dict[Path, str]                  # object path -> group (library / shim / runtime)


def build_mcu(t: Target, arch: str, profile: str) -> Image:
    out = BUILD / t.name / f"{arch}-{profile}"
    if out.exists():
        shutil.rmtree(out)
    (out / "obj").mkdir(parents=True)
    if t.prepare:
        t.prepare()
    flags = ARCHES[arch]["zig"] + PROFILES[profile] + COMMON + t.cflags + t.mcu_cflags + _defs(t) \
        + [f"-I{RT / 'include'}", f"-I{RT}"] + [f"-I{d}" for d in t.include_dirs]
    groups: dict[Path, str] = {}
    units = [(s, t.source_groups.get(s, t.library_label)) for s in t.sources] + [(t.shim, "shim")]
    for src, group in units:
        obj = out / "obj" / _obj_name(src)
        _run(zig_cc() + flags + ["-c", str(src), "-o", str(obj)])
        groups[obj] = group
    rt_obj = out / "obj" / "runtime.o"
    _run(zig_cc() + ARCHES[arch]["zig"] + PROFILES[profile] + COMMON + ["-fno-builtin", f"-I{RT / 'include'}",
                                                                         "-c", str(RT / "runtime.c"), "-o", str(rt_obj)])
    groups[rt_obj] = "runtime"
    elf, mapf = out / "image.elf", out / "image.map"
    roots = ["bench_ops", "bench_n_ops", "bench_outs", "bench_n_outs"]
    # link with zig's ld.lld directly (zig cc does not pass through --Map); no libc, no
    # compiler-rt: anything the code needs from them must come from rt/runtime.c (link fails otherwise)
    _run([sys.executable, "-m", "ziglang", "ld.lld", "-T", str(RT / "link_mcu.ld"), "--gc-sections",
          f"--Map={mapf}", "-e", "bench_ops", "--no-undefined"]
         + [f"--undefined={r}" for r in roots] + [str(o) for o in groups] + ["-o", str(elf)])
    return Image(t.name, arch, profile, elf, mapf, groups)


def build_host(t: Target, profile: str = "O2", extra: list[str] | None = None) -> Path:
    out = BUILD / t.name / f"host-{profile}"
    out.mkdir(parents=True, exist_ok=True)
    exe = out / "host_runner"
    if t.prepare:
        t.prepare()
    cmd = [host_cc()] + PROFILES[profile] + ["-std=c99", "-march=native"] + t.cflags + (extra or []) + _defs(t) \
        + [f"-I{RT}"] + [f"-I{d}" for d in t.include_dirs] \
        + [str(s) for s in t.sources] + [str(t.shim), str(RT / "host_main.c"), "-o", str(exe)]
    _run(cmd)
    return exe


# -- sizes ---------------------------------------------------------------------------------------
def _section_kind(name: str) -> str | None:
    for kind in (".text", ".rodata", ".data", ".bss"):
        if name == kind or name.startswith(kind + "."):
            return kind[1:]
    if name.startswith((".srodata",)):
        return "rodata"
    if name.startswith((".sdata",)):
        return "data"
    if name.startswith((".sbss",)):
        return "bss"
    return None


def object_sizes(obj: Path) -> dict[str, int]:
    """Section sizes of a relocatable object (before linker garbage collection)."""
    sizes = defaultdict(int)
    with open(obj, "rb") as f:
        for sec in ELFFile(f).iter_sections():
            if not sec["sh_flags"] & 0x2:      # SHF_ALLOC
                continue
            kind = _section_kind(sec.name)
            if kind:
                sizes[kind] += sec["sh_size"]
    return {k: sizes.get(k, 0) for k in ("text", "rodata", "data", "bss")}


def image_sizes(img: Image) -> dict:
    """Sizes of the linked image: totals per output section, per group (library / shim / runtime /
    other) from the linker map, and the largest functions."""
    totals = defaultdict(int)
    with open(img.elf, "rb") as f:
        for sec in ELFFile(f).iter_sections():
            if sec["sh_flags"] & 0x2 and sec["sh_size"]:
                kind = _section_kind(sec.name)
                if kind:
                    totals[kind] += sec["sh_size"]
    by_group: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    functions: dict[str, int] = defaultdict(int)
    names = {str(p): g for p, g in img.objects.items()}
    out_sec = None
    # lld map:  VMA LMA Size Align Out In Symbol ; input-section lines look like "<obj>:(<section>)"
    line_re = re.compile(r"^\s*[0-9a-f]+\s+[0-9a-f]+\s+([0-9a-f]+)\s+\d+\s(.*)$")
    for line in img.map.read_text().splitlines():
        m = line_re.match(line)
        if not m:
            continue
        size, rest = int(m.group(1), 16), m.group(2)
        if rest and not rest.startswith(" "):
            out_sec = rest.strip()
            continue
        rest = rest.strip()
        mm = re.match(r"^(.*?):\((.*)\)$", rest)
        if not mm or out_sec is None:
            continue
        kind = _section_kind(out_sec)
        if not kind or size == 0:
            continue
        obj, insec = mm.group(1), mm.group(2)
        group = names.get(obj, "other")
        by_group[group][kind] += size
        if kind == "text" and insec.startswith(".text."):
            functions[f"{insec[6:]}"] += size
    top = sorted(functions.items(), key=lambda kv: -kv[1])[:15]
    return {
        "total": {k: totals.get(k, 0) for k in ("text", "rodata", "data", "bss")},
        "by_group": {g: {k: v.get(k, 0) for k in ("text", "rodata", "data", "bss")} for g, v in sorted(by_group.items())},
        "largest_functions": [{"name": n, "bytes": s} for n, s in top],
        "objects_before_gc": {f"{names[str(p)]}:{p.name}": object_sizes(p) for p in img.objects},
    }
