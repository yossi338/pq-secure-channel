import collections, re, sys
m = open(sys.argv[1]).read()
m = m[m.index("Linker script and memory map"):]
comp = lambda o: ("ML-KEM-768 + SHA3 (mlkem-native)" if "mlkem_native" in o else "X25519 (Monocypher)" if "monocypher" in o
                  else "pqs protocol (HPKE, session)" if "pqs.o" in o else "probe main/startup" if "obj/" in o and ("startup" in o or "size_app" in o)
                  else "SHA-256/HMAC, AES-GCM (mbedTLS)" if "obj/" in o else "libc/libgcc")
sz = collections.Counter()
for sec, size, obj in re.findall(r"^ (\.(?:text|rodata|data|bss)\S*)\s+0x[0-9a-f]+\s+0x([0-9a-f]+)\s+(\S+)", m, re.M):
    kind = "flash" if sec.startswith((".text", ".rodata")) else "flash+ram" if sec.startswith(".data") else "ram"
    sz[(comp(obj), kind)] += int(size, 16)
print("| component | flash (text+rodata) | data (flash+RAM) | bss (RAM) |\n|---|---:|---:|---:|")
for c in sorted({k[0] for k in sz}):
    print(f"| {c} | {sz[(c,'flash')]:,} | {sz[(c,'flash+ram')]:,} | {sz[(c,'ram')]:,} |")
