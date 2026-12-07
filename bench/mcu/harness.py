"""
Unicorn-based runner for freestanding benchmark images (Cortex-M4 Thumb-2 and RV32IMC).

What it measures for one call of a function in the image:
  * executed instructions - exact count of instructions the emulator executed (block hook +
    instruction-length decode; cross-checked against a per-instruction hook by ``--self-test``).
    Unicorn is not cycle-accurate: this is NOT a cycle count.
  * peak stack - the stack region is painted with a pattern before the call and scanned after it;
    the lowest overwritten word gives the high-water mark (conservative only in the unlikely case
    that the code writes the paint pattern itself at the deepest point).
  * the return value (r0 / a0).

No startup code or vector table: the ELF's loadable segments are copied to their run addresses
(.data directly to RAM, .bss zeroed), SP is set to the top of RAM, the return address register
points at a dedicated "return" page, and emulation runs until the PC reaches it.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from unicorn import (UC_ARCH_ARM, UC_ARCH_RISCV, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_RISCV32,
                     UC_MODE_THUMB, UC_PROT_ALL, Uc, UcError)
from unicorn import arm_const as A
from unicorn import riscv_const as R

FLASH_BASE, FLASH_SIZE = 0x0800_0000, 1 << 20       # must match rt/link_mcu.ld
RAM_BASE, RAM_SIZE = 0x2000_0000, 512 << 10
RET_PAGE = 0x0010_0000                               # return trampoline (never executed)
PAINT = 0x5AA5C33C                                   # stack paint word
STACK_GUARD = 64                                     # bytes kept unpainted above static RAM

ARCHES = {
    "cortex-m4": dict(
        zig=["-target", "thumb-freestanding-eabi", "-mcpu=cortex_m4", "-mfloat-abi=soft"],
        description="ARMv7E-M Thumb-2 (Cortex-M4, soft-float ABI, no FPU use)",
        stack_align=8),
    "rv32imc": dict(
        zig=["-target", "riscv32-freestanding-none", "-mcpu=generic_rv32+m+c"],
        description="RISC-V RV32IMC (ilp32)",
        stack_align=16),
}


class EmulationError(RuntimeError):
    pass


@dataclass
class CallResult:
    instructions: int
    stack_bytes: int
    ret: int
    it_conditional: int = 0


def _thumb_count(code: bytes) -> tuple[int, int]:
    """(instructions, instructions under an IT condition) in a Thumb-2 block. Conditional
    instructions in an IT block are counted whether or not their condition holds (on a
    Cortex-M4 a skipped one still occupies the pipeline); Unicorn's per-instruction hook only
    fires for those whose condition holds, see self_test()."""
    n = n_cond = i = 0
    while i + 1 < len(code):
        hw = code[i] | (code[i + 1] << 8)
        if (hw >> 11) in (0x1D, 0x1E, 0x1F):
            i += 4
        else:
            mask = hw & 0x000F
            if (hw & 0xFF00) == 0xBF00 and mask:
                n_cond += 4 - ((mask & -mask).bit_length() - 1)   # IT block length from the mask
            i += 2
        n += 1
    return n, n_cond


def _rv_count(code: bytes) -> tuple[int, int]:
    n = i = 0
    while i < len(code):
        i += 4 if (code[i] & 3) == 3 else 2
        n += 1
    return n, 0


class Machine:
    """One emulated microcontroller with an image loaded. State (RAM) persists across calls."""

    def __init__(self, elf_path: str | Path, arch: str):
        if arch not in ARCHES:
            raise ValueError(f"unknown arch {arch!r}")
        self.arch = arch
        self.elf_path = Path(elf_path)
        if arch == "cortex-m4":
            self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
            self._count = _thumb_count
            self._sp, self._ra, self._a0 = A.UC_ARM_REG_SP, A.UC_ARM_REG_LR, A.UC_ARM_REG_R0
            self._args = [A.UC_ARM_REG_R0, A.UC_ARM_REG_R1, A.UC_ARM_REG_R2, A.UC_ARM_REG_R3]
            trap = struct.pack("<H", 0xE7FE) * 2048          # b .
        else:
            self.uc = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
            self._count = _rv_count
            self._sp, self._ra, self._a0 = R.UC_RISCV_REG_SP, R.UC_RISCV_REG_RA, R.UC_RISCV_REG_A0
            self._args = [getattr(R, f"UC_RISCV_REG_A{i}") for i in range(8)]
            trap = struct.pack("<I", 0x0000006F) * 1024      # j .
        uc = self.uc
        uc.mem_map(FLASH_BASE, FLASH_SIZE, UC_PROT_ALL)
        uc.mem_map(RAM_BASE, RAM_SIZE, UC_PROT_ALL)
        uc.mem_map(RET_PAGE, 0x1000, UC_PROT_ALL)
        uc.mem_write(RET_PAGE, trap)

        self.symbols: dict[str, tuple[int, int]] = {}
        static_end = RAM_BASE
        with open(self.elf_path, "rb") as f:
            elf = ELFFile(f)
            for seg in elf.iter_segments():
                if seg["p_type"] != "PT_LOAD" or seg["p_memsz"] == 0:
                    continue
                vaddr, data = seg["p_vaddr"], seg.data()
                self._check_range(vaddr, seg["p_memsz"])
                uc.mem_write(vaddr, data + bytes(seg["p_memsz"] - len(data)))
            for sec in elf.iter_sections():
                if sec["sh_flags"] & 0x2 and RAM_BASE <= sec["sh_addr"] < RAM_BASE + RAM_SIZE:   # SHF_ALLOC in RAM
                    static_end = max(static_end, sec["sh_addr"] + sec["sh_size"])
                    if sec["sh_type"] == "SHT_NOBITS":
                        uc.mem_write(sec["sh_addr"], bytes(sec["sh_size"]))
                if isinstance(sec, SymbolTableSection):
                    for s in sec.iter_symbols():
                        if s.name and s["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT"):
                            self.symbols[s.name] = (s["st_value"], s["st_size"])
        self.static_ram_end = static_end
        align = ARCHES[arch]["stack_align"]
        self.stack_top = (RAM_BASE + RAM_SIZE) & ~(align - 1)
        self.stack_floor = (static_end + STACK_GUARD + 3) & ~3
        self.icount = self.it_count = 0
        self._block_cache: dict[tuple[int, int], int] = {}
        self._hook = None

    @staticmethod
    def _check_range(addr: int, size: int) -> None:
        for base, length in ((FLASH_BASE, FLASH_SIZE), (RAM_BASE, RAM_SIZE)):
            if base <= addr and addr + size <= base + length:
                return
        raise EmulationError(f"segment 0x{addr:08x}+{size} outside the emulated memory map")

    # -- memory helpers ------------------------------------------------------------------------
    def read(self, addr: int, n: int) -> bytes:
        return bytes(self.uc.mem_read(addr, n))

    def u32(self, addr: int) -> int:
        return struct.unpack("<I", self.read(addr, 4))[0]

    def cstring(self, addr: int, limit: int = 256) -> str:
        raw = self.read(addr, limit)
        return raw.split(b"\0", 1)[0].decode()

    def symbol(self, name: str) -> tuple[int, int]:
        try:
            return self.symbols[name]
        except KeyError:
            raise EmulationError(f"symbol {name!r} not in {self.elf_path.name}") from None

    # -- counting hooks ------------------------------------------------------------------------
    def _on_block(self, uc, address, size, _):
        key = (address, size)
        c = self._block_cache.get(key)
        if c is None:
            c = self._count(bytes(uc.mem_read(address, size)))
            self._block_cache[key] = c
        self.icount += c[0]
        self.it_count += c[1]

    def _on_insn(self, uc, address, size, _):
        self.icount += 1

    # -- calls ---------------------------------------------------------------------------------
    def call(self, addr: int, args: tuple[int, ...] = (), exact_hook: bool = False,
             timeout_s: float = 600.0) -> CallResult:
        """``exact_hook=True`` counts with a per-instruction hook instead (slow; validation only).
        Unicorn reports no IT instructions to that hook, so on Cortex-M4 it counts fewer."""
        """Call the function at ``addr`` (Thumb bit may be set or not) with integer args."""
        uc = self.uc
        if len(args) > len(self._args):
            raise ValueError("too many register args")
        paint_len = self.stack_top - self.stack_floor
        if paint_len <= 1024:
            raise EmulationError("no RAM left for the stack")
        uc.mem_write(self.stack_floor, struct.pack("<I", PAINT) * (paint_len // 4))
        uc.reg_write(self._sp, self.stack_top)
        for reg, val in zip(self._args, args):
            uc.reg_write(reg, val & 0xFFFFFFFF)
        if self.arch == "cortex-m4":
            uc.reg_write(self._ra, RET_PAGE | 1)
            begin = addr | 1
        else:
            uc.reg_write(self._ra, RET_PAGE)
            begin = addr
        self.icount = self.it_count = 0
        hook = uc.hook_add(UC_HOOK_CODE if exact_hook else UC_HOOK_BLOCK,
                           self._on_insn if exact_hook else self._on_block)
        try:
            uc.emu_start(begin, RET_PAGE, timeout=int(timeout_s * 1e6))
        except UcError as e:
            pc = uc.reg_read(A.UC_ARM_REG_PC if self.arch == "cortex-m4" else R.UC_RISCV_REG_PC)
            raise EmulationError(f"emulation fault at pc=0x{pc:08x}: {e}") from None
        finally:
            uc.hook_del(hook)
        pc = uc.reg_read(A.UC_ARM_REG_PC if self.arch == "cortex-m4" else R.UC_RISCV_REG_PC)
        if (pc & ~1) != RET_PAGE:
            raise EmulationError(f"call did not return (pc=0x{pc:08x}; timeout?)")
        stack = self._stack_used()
        ret = uc.reg_read(self._a0)
        ret = ret - (1 << 32) if ret & 0x80000000 else ret
        return CallResult(self.icount, stack, ret, self.it_count)

    def _stack_used(self) -> int:
        n = (self.stack_top - self.stack_floor) // 4
        words = struct.unpack(f"<{n}I", self.read(self.stack_floor, n * 4))
        for i, w in enumerate(words):
            if w != PAINT:
                if i == 0:
                    raise EmulationError("stack overflowed into static RAM (paint region exhausted)")
                return self.stack_top - (self.stack_floor + 4 * i)
        return 0


# -- benchmark-shim protocol (see rt/bench_shim.h) ----------------------------------------------
@dataclass
class OpResult:
    name: str
    flags: int
    ret: int
    instructions: int
    stack_bytes: int
    it_conditional: int = 0


def run_shim(elf_path: str | Path, arch: str, exact_hook: bool = False) -> tuple[list[OpResult], dict[str, bytes]]:
    """Run every op of a benchmark shim once in table order; return per-op results and outputs."""
    m = Machine(elf_path, arch)
    ops_addr, _ = m.symbol("bench_ops")
    n_ops = m.u32(m.symbol("bench_n_ops")[0])
    outs_addr, _ = m.symbol("bench_outs")
    n_outs = m.u32(m.symbol("bench_n_outs")[0])
    results = []
    for i in range(n_ops):
        name_p, fn, flags = struct.unpack("<III", m.read(ops_addr + 12 * i, 12))
        r = m.call(fn, exact_hook=exact_hook)
        results.append(OpResult(m.cstring(name_p), flags, r.ret, r.instructions, r.stack_bytes, r.it_conditional))
    outs = {}
    for i in range(n_outs):
        name_p, data_p, length = struct.unpack("<III", m.read(outs_addr + 12 * i, 12))
        outs[m.cstring(name_p)] = m.read(data_p, length)
    return results, outs


def self_test(elf_path: str | Path, arch: str, max_instructions: int = 2_000_000) -> dict:
    """Cross-check the fast block counter against Unicorn's per-instruction hook on every op of a
    shim. RV32: counts must be equal. Thumb: the code hook skips IT-conditional instructions whose
    condition fails, so 0 <= block_count - code_hook_count <= IT-conditional instructions must hold.
    Stack and return values must be identical. Ops longer than ``max_instructions`` are run but
    not compared (the per-instruction hook costs ~1 s per million instructions)."""
    fast_ops, fast_outs = run_shim(elf_path, arch)
    m = Machine(elf_path, arch)
    ops_addr, _ = m.symbol("bench_ops")
    n_ops = m.u32(m.symbol("bench_n_ops")[0])
    checks = []
    for i in range(n_ops):
        _, fn, _ = struct.unpack("<III", m.read(ops_addr + 12 * i, 12))
        f = fast_ops[i]
        if f.instructions > max_instructions:
            m.call(fn)                       # keep state in step, no comparison
            checks.append({"op": f.name, "skipped": f"> {max_instructions:,} instructions"})
            continue
        exact = m.call(fn, exact_hook=True)
        checks.append({"op": f.name, "block_count": f.instructions, "code_hook_count": exact.instructions,
                       "it_conditional": f.it_conditional,
                       "ok": 0 <= f.instructions - exact.instructions <= f.it_conditional
                       and (arch != "rv32imc" or f.instructions == exact.instructions)
                       and f.stack_bytes == exact.stack_bytes and f.ret == exact.ret})
    return {"ok": all(c.get("ok", True) for c in checks), "ops": checks,
            "compared": sum("ok" in c for c in checks)}


def profile_shim(elf_path: str | Path, arch: str, top: int = 8) -> dict[str, list[dict]]:
    """Instructions per function for every op of a shim (attribution by the function containing
    each executed basic block; inlined code counts for its caller). Same counts as run_shim."""
    import bisect
    m = Machine(elf_path, arch)
    funcs = []
    with open(m.elf_path, "rb") as f:
        for s in ELFFile(f).get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                funcs.append((s["st_value"] & ~1, s.name))
    funcs.sort()
    addrs = [a for a, _ in funcs]
    per_fn: dict[str, int] = {}
    cache: dict[tuple[int, int], tuple[int, str]] = {}

    def on_block(uc, address, size, _):
        c = cache.get((address, size))
        if c is None:
            i = bisect.bisect_right(addrs, address) - 1
            c = (m._count(bytes(uc.mem_read(address, size)))[0], funcs[i][1] if i >= 0 else "?")
            cache[(address, size)] = c
        per_fn[c[1]] = per_fn.get(c[1], 0) + c[0]

    hook = m.uc.hook_add(UC_HOOK_BLOCK, on_block)
    ops_addr, _ = m.symbol("bench_ops")
    n_ops = m.u32(m.symbol("bench_n_ops")[0])
    out = {}
    try:
        for i in range(n_ops):
            name_p, fn, flags = struct.unpack("<III", m.read(ops_addr + 12 * i, 12))
            per_fn.clear()
            m.call(fn)
            if flags & 1:
                continue
            total = sum(per_fn.values())
            out[m.cstring(name_p)] = [{"function": k, "instructions": v, "share": round(v / total, 3)}
                                      for k, v in sorted(per_fn.items(), key=lambda kv: -kv[1])[:top]]
    finally:
        m.uc.hook_del(hook)
    return out
