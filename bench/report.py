"""
Render bench/results/*.json as Markdown tables (bench/RESULTS.md).

    python bench/report.py [--python bench/results/python.json] [--mcu bench/results/mcu.json] [--out bench/RESULTS.md]
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent

# pqm4 benchmarks.md (mupq/pqm4, master; NUCLEO-L4R5ZI at 24 MHz, arm-none-eabi-gcc), ML-KEM-768,
# average cycles and stack bytes. Quoted for orientation only: different code (PQClean "clean"
# vs mlkem-native), different compiler, real hardware cycles vs emulated instruction counts.
PQM4_MLKEM768 = {
    "clean": {"cycles": (988_722, 1_138_225, 1_387_984), "stack": (10_248, 13_384, 14_480)},
    "m4fspeed": {"cycles": (642_096, 658_754, 707_827), "stack": (5_396, 6_468, 6_452)},
    "m4fstack": {"cycles": (644_195, 664_654, 714_194), "stack": (2_820, 2_860, 2_844)},
}


# mlkem-native v2.1.0 mlkem_native.h: MLK_TOTAL_ALLOC_768_{KEYPAIR_NO_PCT,ENCAPS,DECAPS} - the bytes of
# large structures the library allocates per operation (on the stack by default): a lower bound
# for its peak stack.
MLK_TOTAL_ALLOC_768 = (10_176, 13_248, 14_336)


def _n(x, d=0) -> str:
    if x is None:
        return "-"
    return f"{x:,.{d}f}"


def _t(stat: dict, d=1) -> str:
    return f"{_n(stat['median_us'], d)} ({_n(stat['p95_us'], d)})"


def python_section(p: dict) -> list[str]:
    e = p["environment"]
    L = ["## Python package (server / gateway / Linux device)", "",
         f"Host: {e['cpu']} ({e['logical_cpus']} logical CPUs), {e['os']}, {e['python_impl']} {e['python']}, "
         f"cryptography {e['cryptography']}, {e['openssl']}, pqchannel {e['pqchannel']}, {e['date']}"
         + (" — **quick mode (noisy)**" if p.get("quick") else "") + ".", "",
         "Times are median (p95) in microseconds per operation, single thread. "
         "See README.md for the method.", ""]
    if "sessions" in p:
        L += ["### Session hello (docs/PROTOCOL_SESSION.md)", "",
              "| KEM | device auth | hello bytes | device: create hello | server: accept hello | accepts/s |",
              "|---|---|---:|---:|---:|---:|"]
        for r in p["sessions"]:
            L.append(f"| {r['kem']} | {r['auth']} | {r['hello_bytes']:,} | {_t(r['device_create'])} | "
                     f"{_t(r['server_accept'])} | {_n(r['server_accept']['ops_per_s'])} |")
        L.append("")
    if "messages" in p:
        L += ["### Session messages (AES-256-GCM, 34 bytes overhead)", "",
              "| payload | message | device seal | server open (lookup + replay window) | server seal | device open | seal MB/s |",
              "|---:|---:|---:|---:|---:|---:|---:|"]
        for r in p["messages"]:
            L.append(f"| {r['payload_bytes']:,} B | {r['message_bytes']:,} B | {_t(r['device_seal'], 2)} | "
                     f"{_t(r['server_open'], 2)} | {_t(r['server_seal'], 2)} | {_t(r['device_open'], 2)} | "
                     f"{_n(r['device_seal']['MB_per_s'], 0)} |")
        L.append("")
    if "kem" in p:
        L += ["### KEM primitives and HPKE envelope (1 KiB)", "",
              "| scheme | public key | ciphertext | keygen | encaps | decaps | envelope seal | envelope open |",
              "|---|---:|---:|---:|---:|---:|---:|---:|"]
        for r in p["kem"]:
            L.append(f"| {r['kem']} | {r['public_key_bytes']:,} | {r['ciphertext_bytes']:,} | {_t(r['keygen'])} | "
                     f"{_t(r['encapsulate'])} | {_t(r['decapsulate'])} | {_t(r['envelope_seal_1KiB'])} | "
                     f"{_t(r['envelope_open_1KiB'])} |")
        L.append("")
    if "sign" in p:
        L += ["### Signatures (1 KiB message)", "",
              "| scheme | public key | signature | keygen | sign | verify |", "|---|---:|---:|---:|---:|---:|"]
        for r in p["sign"]:
            L.append(f"| {r['scheme']} | {r['public_key_bytes']:,} | {r['signature_bytes']:,} | {_t(r['keygen'])} | "
                     f"{_t(r['sign_1KiB'])} | {_t(r['verify_1KiB'])} |")
        L.append("")
    if "ohttp" in p:
        o = p["ohttp"]
        L += ["### OHTTP (PQC-2)", "", "| case | median (p95) us | per second |", "|---|---:|---:|"]
        for k, v in o.items():
            if k.startswith("encapsulation_roundtrip_"):
                L.append(f"| encapsulation round trip, {k.split('_', 2)[2]} (client seal + gateway open + response "
                         f"seal/open, 256 B body; request {v['request_bytes']} B) | {_t(v)} | {_n(v['ops_per_s'])} |")
        g = o.get("gateway_roundtrip", {})
        if "ohttp" in g:
            L.append(f"| full gateway request, in-process ASGI (OHTTPClient → gateway → upstream app) | "
                     f"{_t(g['ohttp'], 0)} | {_n(g['ohttp']['ops_per_s'])} |")
            L.append(f"| baseline: plain request to the same upstream app, same test client | "
                     f"{_t(g['plain_baseline'], 0)} | {_n(g['plain_baseline']['ops_per_s'])} |")
        elif g:
            L.append(f"| full gateway request | {g.get('skipped')} | |")
        L.append("")
    if "edge" in p:
        e2 = p["edge"]
        L += ["### Edge tunnel over localhost", "",
              "| measure | tunnel (wrap → unwrap) | direct TCP baseline |", "|---|---:|---:|",
              f"| throughput, {e2['bytes_per_run'] >> 20} MiB one way | {e2['tunnel_MB_per_s']} MB/s | "
              f"{e2['direct_tcp_MB_per_s']} MB/s |",
              f"| connect + first byte round trip | {e2['tunnel_connect_first_byte_ms']} ms | "
              f"{e2['direct_connect_first_byte_ms']} ms |", "", f"_{e2['note']}._", ""]
    return L


def mcu_section(m: dict) -> list[str]:
    e = m["environment"]
    L = ["## C on emulated microcontrollers (Unicorn) and host-native", "",
         f"Toolchain: zig cc {e['zig']} (clang/LLVM, ld.lld), Unicorn {e['unicorn']}; host runner: {e['host_cc']} "
         f"on {e['host_cpu']}" + (" — **quick mode**" if m.get("quick") else "") + ".", "",
         "**Instruction counts are not cycle counts.** The 'rough M4 estimate' columns assume "
         f"{e['m4_time_estimate']}; they ignore flash wait states, bus contention and pipeline effects "
         "(see README.md). Stack = peak stack of the call, measured by painting.", ""]
    for name, t in m["targets"].items():
        if name.startswith("pqchannel-c"):
            continue
        L += [f"### {name}", "", t["description"] + ".", ""]
        host = t["host"]["timing"]
        L += ["| arch | profile | op | instructions | rough M4 cycles | ms @ 64 MHz | ms @ 168 MHz | peak stack (B) |",
              "|---|---|---|---:|---:|---:|---:|---:|"]
        for b in t["builds"]:
            for o in b["ops"]:
                r = o.get("rough_estimate")
                L.append(f"| {b['arch']} | {b['profile']} | {o['op']} | {o['instructions']:,} | "
                         + (f"~{r['cycles']:,} | ~{r['ms_at_64MHz']} | ~{r['ms_at_168MHz']} | " if r else "- | - | - | ")
                         + f"{o['stack_bytes']:,} |")
        L += ["", "Code size of the linked image (bytes; `--gc-sections`, only what the benchmarked ops reach):", "",
              "| arch | profile | library .text | library .rodata | image .text | image .rodata | .data | .bss (shim buffers) |",
              "|---|---|---:|---:|---:|---:|---:|---:|"]
        for b in t["builds"]:
            lib = next((v for g, v in b["sizes"]["by_group"].items() if g not in ("shim", "runtime", "other")),
                       {"text": 0, "rodata": 0})
            tot = b["sizes"]["total"]
            L.append(f"| {b['arch']} | {b['profile']} | {lib['text']:,} | {lib['rodata']:,} | {tot['text']:,} | "
                     f"{tot['rodata']:,} | {tot['data']:,} | {tot['bss']:,} |")
        L += ["", "Host-native (" + t["host"]["build"] + "), median (p95):", "",
              "| op | median | p95 |", "|---|---:|---:|"]
        for op, v in host.items():
            L.append(f"| {op} | {v['median_ns'] / 1e3:,.1f} us | {v['p95_ns'] / 1e3:,.1f} us |")
        L += ["", "Validation:", ""]
        ic = t.get("independent_check")
        if ic:
            L.append(f"- independent check vs {ic['reference']}: **{'pass' if ic['ok'] else 'FAIL'}** "
                     f"(public key {'matches' if ic.get('public_key_matches') else 'differs'}, "
                     f"shared secret {'matches' if ic.get('shared_secret_matches') else 'differs'})")
        for b in t["builds"]:
            st = b.get("counter_self_test")
            L.append(f"- {b['arch']} {b['profile']}: emulated outputs {'identical to' if b['outputs_match_host'] else 'DIFFER from'} "
                     "the host-native build"
                     + (f"; instruction counter self-test {'pass' if st['ok'] else 'FAIL'}" if st else ""))
        L.append("")
    if any(n.startswith("mlkem768") for n in m["targets"]):
        L += ["### Reference: pqm4 ML-KEM-768 on a real Cortex-M4 (approximate orientation only)", "",
              "From mupq/pqm4 `benchmarks.md` (NUCLEO-L4R5ZI at 24 MHz, no flash wait states, arm-none-eabi-gcc). "
              "Different implementation (PQClean-derived `clean`, hand-written assembly `m4f*`), different compiler, "
              "real cycles vs our emulated instruction counts.", "",
              "| pqm4 impl | keypair cycles | encaps cycles | decaps cycles | keypair stack | encaps stack | decaps stack |",
              "|---|---:|---:|---:|---:|---:|---:|"]
        for impl, v in PQM4_MLKEM768.items():
            c, s = v["cycles"], v["stack"]
            L.append(f"| {impl} | {c[0]:,} | {c[1]:,} | {c[2]:,} | {s[0]:,} | {s[1]:,} | {s[2]:,} |")
        L.append("")
        L += mlkem_notes(m)
    return L


def _ops(m: dict, target: str, arch: str, prof: str) -> dict | None:
    t = m["targets"].get(target)
    for b in (t or {}).get("builds", []):
        if b["arch"] == arch and b["profile"] == prof:
            return {o["op"]: o for o in b["ops"]}
    return None


def mlkem_notes(m: dict) -> list[str]:
    """Plain-language comparison with pqm4 and the library's own allocation figures."""
    ops = _ops(m, "mlkem768", "cortex-m4", "O2")
    if not ops:
        return []
    names = ("keypair", "encaps", "decaps")
    ins = [ops[n]["instructions"] for n in names]
    stk = [ops[n]["stack_bytes"] for n in names]
    clean = PQM4_MLKEM768["clean"]
    ratio = [i / c for i, c in zip(ins, clean["cycles"])]
    L = ["### How the ML-KEM-768 numbers compare", "",
         f"- **Speed.** mlkem-native portable C on the emulated M4 (-O2) executes {ins[0]:,} / {ins[1]:,} / "
         f"{ins[2]:,} instructions for keypair / encaps / decaps, i.e. {ratio[0]:.2f} / {ratio[1]:.2f} / "
         f"{ratio[2]:.2f} instructions per pqm4 `clean` *cycle*. With the assumed 1.3 cycles/instruction that "
         f"lands within roughly +-15% of pqm4 `clean` (~{ins[0] * 1.3 / 1e6:.2f}M / ~{ins[1] * 1.3 / 1e6:.2f}M / "
         f"~{ins[2] * 1.3 / 1e6:.2f}M vs {clean['cycles'][0] / 1e6:.2f}M / {clean['cycles'][1] / 1e6:.2f}M / "
         f"{clean['cycles'][2] / 1e6:.2f}M cycles): the order of magnitude expected for portable C "
         "(~1M cycles per operation). It cannot be more precise than that: different C code (mlkem-native vs "
         "PQClean), different compiler (clang vs gcc), and our cycle factor is assumed, not measured. "
         "Hand-written M4 assembly (pqm4 `m4fspeed`) is ~1.5-2x faster than `clean`; mlkem-native has no Armv7-M "
         "assembly backend in this version.",
         f"- **Stack.** Measured {stk[0]:,} / {stk[1]:,} / {stk[2]:,} B. mlkem-native declares "
         f"{MLK_TOTAL_ALLOC_768[0]:,} / {MLK_TOTAL_ALLOC_768[1]:,} / {MLK_TOTAL_ALLOC_768[2]:,} B of large "
         "structures for these operations (`MLK_TOTAL_ALLOC_768_*`, a lower bound); the measurement adds "
         f"~{min(s - a for s, a in zip(stk, MLK_TOTAL_ALLOC_768)) / 1024:.1f}-"
         f"{max(s - a for s, a in zip(stk, MLK_TOTAL_ALLOC_768)) / 1024:.1f} KiB of Keccak state, locals, "
         "spills and call frames (not broken down further), and is ~4 KiB above pqm4 `clean` (a different code base).",
    ]
    ser = _ops(m, "mlkem768-serial", "cortex-m4", "O2")
    if ser:
        si = [ser[n]["instructions"] for n in names]
        ss = [ser[n]["stack_bytes"] for n in names]
        L.append(f"- **`MLK_CONFIG_SERIAL_FIPS202_ONLY`** (one Keccak state instead of four for matrix generation) "
                 f"is both faster without SIMD ({(1 - si[1] / ins[1]) * 100:.0f}% fewer instructions for encaps on "
                 f"M4) and smaller ({stk[1] - ss[1]:,} B less stack for encaps): worth considering for the device SDK.")
    os_ops = _ops(m, "mlkem768", "cortex-m4", "Os")
    if os_ops:
        b2 = {b["profile"]: b for b in m["targets"]["mlkem768"]["builds"] if b["arch"] == "cortex-m4"}
        t2, ts = (b2[p]["sizes"]["by_group"].get("mlkem-native", {}).get("text", 0) for p in ("O2", "Os"))
        L.append(f"- **-Os vs -O2 on M4**: library code {ts:,} B vs {t2:,} B (-{(1 - ts / t2) * 100:.0f}%) for "
                 f"+{(os_ops['encaps']['instructions'] / ins[1] - 1) * 100:.0f}% instructions (encaps).")
    L.append("")
    return L


PQC_SIZES = (16, 64, 256, 1024)
PQC_CONNECTS = (("connect_xwing_none", "X-Wing", "none"), ("connect_xwing_psk", "X-Wing", "psk"),
                ("connect_mlkem768_none", "ML-KEM-768", "none"), ("connect_mlkem768_psk", "ML-KEM-768", "psk"),
                ("connect_mlkem1024_psk", "ML-KEM-1024", "psk"), ("connect_x25519_none", "DHKEM-X25519", "none"))
LIB_GROUPS = ("pqchannel-c", "mlkem-native", "bearssl", "runtime")


def _ms(instr: int, mhz: int) -> str:
    return f"~{instr * 1.3 / (mhz * 1e3):.1f}"


def _py_device(py: dict | None, op: str) -> float | None:
    """Python device-side median (us) for a shim op name, from python.json."""
    if not py:
        return None
    for name, kem, auth in PQC_CONNECTS:
        if op == name:
            for r in py.get("sessions", []):
                if r["kem"] == kem and r["auth"] == auth:
                    return r["device_create"]["median_us"]
            return None
    kind, _, n = op.partition("_")
    for r in py.get("messages", []):
        if n.isdigit() and r["payload_bytes"] == int(n):
            return r["device_seal" if kind == "seal" else "device_open"]["median_us"]
    return None


def pqchannel_section(m: dict, py: dict | None) -> list[str]:
    t = m["targets"].get("pqchannel-c")
    if not t:
        return []
    B = {(b["arch"], b["profile"]): b for b in t["builds"]}
    ops = {k: {o["op"]: o for o in b["ops"]} for k, b in B.items()}
    host = t["host"]["timing"]
    cols = [k for k in (("cortex-m4", "O2"), ("cortex-m4", "Os"), ("rv32imc", "O2"), ("rv32imc", "Os")) if k in B]
    m4 = ("cortex-m4", "O2") if ("cortex-m4", "O2") in ops else cols[0]
    L = ["## pqchannel-c device SDK (`c/`), emulated Cortex-M4 / RV32IMC and host-native", "",
         t["description"] + ". Inputs are the device KATs (`c/tests/kat/device_hello_v1.json`: server keys, "
         "PSKs, timestamps, recorded RNG streams); flags as in `c/README.md` (`-ffreestanding`, "
         "`-DPQC_CONFIG_DEVICE_ONLY`, `-DBR_*_UNALIGNED=0`) plus this harness's common flags. "
         "Messages: 64-message replay window, aad = 17-byte MQTT-like topic; `open_*` include restoring a "
         "104-byte session snapshot (`session_restore`, a few hundred instructions) so they are repeatable.", "",
         "### Executed instructions per call", "",
         "| op | " + " | ".join(f"{a} {p}" for a, p in cols) + " | rough M4 ms @ 64 / 168 MHz | peak stack M4 / RV32 (B) | host-native |",
         "|---|" + "---:|" * len(cols) + "---:|---:|---:|"]
    for op in ops[m4]:
        if op == "session_restore":
            continue
        ins = [ops[c][op]["instructions"] if op in ops[c] else None for c in cols]
        i4 = ops[m4][op]["instructions"]
        rv = ops.get(("rv32imc", "O2"), {}).get(op)
        h = host.get(op)
        L.append(f"| {op} | " + " | ".join(_n(x) for x in ins)
                 + f" | {_ms(i4, 64)} / {_ms(i4, 168)} | {ops[m4][op]['stack_bytes']:,} / "
                 + (f"{rv['stack_bytes']:,}" if rv else "-") + " | "
                 + (f"{h['median_ns'] / 1e3:,.1f} us" if h else "-") + " |")
    L += ["", "Rough ms use the M4 -O2 count x 1.3 cycles/instruction (assumption, see README). Host-native: "
          + t["host"]["build"] + ", median.", ""]
    noburn = m["targets"].get("pqchannel-c-noburn")
    if noburn:
        nb = {(b["arch"], b["profile"]): {o["op"]: o for o in b["ops"]} for b in noburn["builds"]}
        if m4 in nb:
            L += ["Peak stack with and without the library's stack scrubbing (`PQC_CONFIG_BURN_STACK`, default on; "
                  f"{m4[0]} {m4[1]}):", "", "| op | scrubbing on (default) | scrubbing off |", "|---|---:|---:|"]
            for op in ("connect_xwing_psk", "connect_mlkem768_psk", "connect_mlkem1024_psk", "connect_x25519_none",
                       "seal_64", "open_64"):
                if op in ops[m4] and op in nb[m4]:
                    L.append(f"| {op} | {ops[m4][op]['stack_bytes']:,} | {nb[m4][op]['stack_bytes']:,} |")
            L.append("")
    prof = B[m4].get("function_profile")
    if prof:
        L += [f"Where the instructions go ({m4[0]} {m4[1]}, share of the call):", ""]
        for op in ("connect_xwing_psk", "connect_mlkem768_psk", "seal_1024"):
            if op in prof:
                L.append(f"- `{op}`: " + ", ".join(f"{x['function']} {x['share'] * 100:.0f}%" for x in prof[op][:6]))
        L.append("")
    # sizes
    L += ["### Linked device library size (`--gc-sections`, bytes)", "",
          "Library = pqchannel-c + mlkem-native + BearSSL subset + the `memcpy`/`memset` runtime; excludes the "
          "benchmark shim and its buffers. `.data` / `.bss` of the library: see last column.", "",
          "| build | arch | profile | pqchannel-c | mlkem-native | BearSSL | runtime | library .text | library .rodata | library .data + .bss |",
          "|---|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    for tname, label in (("pqchannel-c-min", "X-Wing + ML-KEM-768"), ("pqchannel-c", "all four KEMs")):
        tt = m["targets"].get(tname)
        for b in (tt or {}).get("builds", []):
            g = b["sizes"]["by_group"]
            z = {"text": 0, "rodata": 0, "data": 0, "bss": 0}
            txt = sum(g.get(k, z)["text"] for k in LIB_GROUPS)
            ro = sum(g.get(k, z)["rodata"] for k in LIB_GROUPS)
            ram = sum(g.get(k, z)["data"] + g.get(k, z)["bss"] for k in LIB_GROUPS)
            L.append(f"| {label} | {b['arch']} | {b['profile']} | "
                     + " | ".join(f"{g.get(k, z)['text']:,}" for k in LIB_GROUPS)
                     + f" | **{txt:,}** | {ro:,} | {ram:,} |")
    L += ["", "Static RAM the application provides: `pqc_session` 104 B per session, the hello buffer "
          "(1,171 B for X-Wing with a 10-byte device id, 1,139 B for ML-KEM-768) and one message buffer "
          "(payload + 34 B); plus the stack above. Merged string constants (~0.4-0.5 KB `.rodata` attributed "
          "to no single object, mostly the shim's op names) are not counted.", ""]
    # device session cost
    seal = "seal_64"
    if "connect_xwing_psk" in ops[m4] and seal in ops[m4]:
        c4, s4 = ops[m4]["connect_xwing_psk"]["instructions"], ops[m4][seal]["instructions"]
        hc, hs = host.get("connect_xwing_psk"), host.get(seal)
        pc, ps = _py_device(py, "connect_xwing_psk"), _py_device(py, seal)
        L += ["### Device session cost: connect (X-Wing + PSK) + N messages of 64 B", "",
              "| N | M4 instructions | rough M4 ms @ 64 MHz | @ 168 MHz | per message incl. connect share @ 64 MHz | "
              "C host-native | Python (this host) |", "|---:|---:|---:|---:|---:|---:|---:|"]
        for n in (1, 10, 100, 1000):
            tot = c4 + n * s4
            L.append(f"| {n:,} | {tot:,} | {_ms(tot, 64)} | {_ms(tot, 168)} | {_ms(tot // n, 64)} | "
                     + (f"{(hc['median_ns'] + n * hs['median_ns']) / 1e3:,.0f} us" if hc and hs else "-") + " | "
                     + (f"{pc + n * ps:,.0f} us" if pc and ps else "-") + " |")
        L += ["", f"The connect costs as much as ~{c4 // s4:,} messages of 64 B: keep sessions long-lived "
              "(reconnect only after reboot or key rotation).", ""]
    # C on M4 vs Python on a Linux device
    if py:
        L += ["### C on a Cortex-M4 vs Python on a Linux device", "",
              "Same operations, device side. M4: emulated instruction count (-O2) and the rough time at 168 MHz; "
              "C host-native and Python on this benchmark host (an x86-64 server core: a Linux single-board "
              "computer such as a Raspberry Pi is several times slower). Python uses OpenSSL (AES-NI, assembly "
              "X25519); the C library uses portable constant-time C (bitsliced AES, BearSSL X25519).", "",
              "| operation | M4 instructions | rough M4 @ 168 MHz | C host-native | Python on this host |",
              "|---|---:|---:|---:|---:|"]
        for op in [c[0] for c in PQC_CONNECTS[:4]] + [f"seal_{n}" for n in PQC_SIZES] + [f"open_{n}" for n in PQC_SIZES]:
            if op not in ops[m4]:
                continue
            i4 = ops[m4][op]["instructions"]
            ms = i4 * 1.3 / 168e3
            h, p = host.get(op), _py_device(py, op)
            L.append(f"| {op} | {i4:,} | ~{ms:,.2f} ms | " + (f"{h['median_ns'] / 1e3:,.1f} us" if h else "-")
                     + " | " + (f"{p:,.1f} us" if p else "-") + " |")
        L.append("")
    # validation
    L += ["### Validation", ""]
    for tname in ("pqchannel-c", "pqchannel-c-min", "pqchannel-c-noburn"):
        tt = m["targets"].get(tname)
        if not tt:
            continue
        ic = tt.get("independent_check", {})
        builds = ", ".join(f"{b['arch']} {b['profile']}" for b in tt["builds"])
        same = all(b["outputs_match_host"] for b in tt["builds"])
        st = [b["counter_self_test"]["ok"] for b in tt["builds"] if "counter_self_test" in b]
        L.append(f"- `{tname}` ({builds}): emulated outputs {'identical to' if same else 'DIFFER from'} host-native; "
                 f"hellos equal the device KATs: {'yes' if all(ic.get('hello_equals_kat', {}).values()) else 'NO'}; "
                 f"Python SessionServer accepts every hello, opens every sealed message, and the device opened "
                 f"what Python sealed: {'yes' if ic.get('ok') else 'NO'}"
                 + (f"; counter self-test {'pass' if all(st) else 'FAIL'}" if st else "") + ".")
    L.append("")
    return L


def render(py: dict | None, mcu: dict | None) -> str:
    L = ["# Benchmark results", "",
         "Generated by `python bench/run_all.py` (see `bench/README.md` for method and limitations). "
         "Raw data: `bench/results/*.json`.", ""]
    if py:
        L += python_section(py)
    if mcu:
        L += pqchannel_section(mcu, py)
        L += mcu_section(mcu)
    return "\n".join(L) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--python", default=str(HERE / "results" / "python.json"))
    ap.add_argument("--mcu", default=str(HERE / "results" / "mcu.json"))
    ap.add_argument("--out", default=str(HERE / "RESULTS.md"))
    a = ap.parse_args()
    load = lambda p: json.loads(Path(p).read_text()) if Path(p).exists() else None  # noqa: E731
    Path(a.out).write_text(render(load(a.python), load(a.mcu)))
    print(a.out)


if __name__ == "__main__":
    main()
