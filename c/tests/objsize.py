"""Print text / data / bss sizes of 32-bit ELF relocatable objects (like `size`), no binutils needed.

usage: python objsize.py file.o [...]
"""
import struct
import sys

SHF_ALLOC, SHF_WRITE, SHF_EXECINSTR = 0x2, 0x1, 0x4
SHT_NOBITS = 8


def sizes(path):
    data = open(path, "rb").read()
    assert data[:4] == b"\x7fELF" and data[4] == 1, f"{path}: not a 32-bit ELF"
    end = "<" if data[5] == 1 else ">"
    shoff, = struct.unpack_from(end + "I", data, 0x20)
    shentsize, shnum = struct.unpack_from(end + "HH", data, 0x2E)
    text = rodata = rw = bss = 0
    for i in range(shnum):
        _name, typ, flags, _addr, _off, size = struct.unpack_from(end + "IIIIII", data, shoff + i * shentsize)
        if not flags & SHF_ALLOC:
            continue
        if typ == SHT_NOBITS:
            bss += size
        elif flags & SHF_EXECINSTR:
            text += size
        elif flags & SHF_WRITE:
            rw += size
        else:
            rodata += size
    return text, rodata, rw, bss


def main():
    if sys.argv[1] == "--elf":   # linked image: same columns, one row
        sys.argv[1:2] = []
    rows = [(p.rsplit("/", 1)[-1],) + sizes(p) for p in sys.argv[1:]]
    print(f"{'object':28} {'text':>8} {'rodata':>8} {'data':>6} {'bss':>6}")
    tot = [0, 0, 0, 0]
    for name, *vals in rows:
        print(f"{name:28} {vals[0]:8} {vals[1]:8} {vals[2]:6} {vals[3]:6}")
        tot = [a + b for a, b in zip(tot, vals)]
    print(f"{'total':28} {tot[0]:8} {tot[1]:8} {tot[2]:6} {tot[3]:6}")


if __name__ == "__main__":
    main()
