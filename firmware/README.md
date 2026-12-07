# firmware: the session protocol on an emulated low-power device

Runs the **device side** of pq-secure-channel's compact IoT session protocol (docs/PROTOCOL_SESSION.md:
X-Wing = ML-KEM-768 + X25519, HPKE RFC 9180 mode_psk, HKDF-SHA256, AES-256-GCM) as C code on an
emulated **Arm Cortex-M4** (QEMU `mps2-an386`) and **Cortex-M3** (`mps2-an385`). It checks the code against
official / repo vectors and runs a full live session with the repo's unmodified Python `SessionServer`
over a real MQTT broker (Mosquitto).

It reads the repository's KAT JSON files (`../tests/kat`) and imports `../src` for the server role of the
live test. It runs in CI on every push (job "device emulation" in `.github/workflows/ci.yml`).

This is a **reference port for testing**, not a production device SDK: it is X-Wing only, does not sign
hellos, and uses table-based (not constant-time) AES from mbedTLS. Use a hardware AES engine or a
bitsliced AES, and the MCU's TRNG, on real devices.

## Layout

| path | what |
|---|---|
| `port/pqs.h`, `port/pqs.c` | reference C device port: X-Wing, HPKE key schedule (exporter), hello, seal/open, 64-msg replay window (~330 lines, no heap) |
| `port/mbedtls_config_pq.h` | minimal mbedTLS config (SHA-256/HMAC, AES-GCM only) |
| `fw/startup.c`, `fw/mps2_an386.ld` | bare-metal startup (vector table, stack painting, semihosting argv), linker script (RAM capped at 256 KB) |
| `fw/kat_main.c` | KAT runner (host or emulator) reading `build/kat.txt` |
| `fw/bench_main.c` | per-operation benchmark (instruction counts + stack high-water) |
| `fw/device_main.c`, `fw/uart.c` | emulated smart meter speaking a line protocol on UART0 |
| `fw/size_app.c` | size probe: only what a device links (connect + seal + open) |
| `harness/kat_export.py` | converts the repo's JSON KATs to the line format `build/kat.txt` |
| `harness/bench.py` | runs the bench under QEMU with the instruction-count plugin, prints a table |
| `harness/size_report.sh`, `harness/map_sizes.py` | flash/RAM per component from the linker map |
| `harness/e2e_mqtt.py` | QEMU device -> UART -> bridge -> Mosquitto -> Python SessionServer (+ spy, + impostor test) |
| `tools/qemu-plugin/insncount.c` | QEMU 8.2 TCG plugin: instructions executed between `bench_start()`/`bench_stop()` |
| `fetch_deps.sh` | fetches `third_party/` at pinned tags and checks the commits: mlkem-native **v2.1.0** (4d69d6b), Monocypher **4.0.2** (0d85f98), mbedTLS **3.6.2** (107ea89); and QEMU's plugin header (GPL-2.0-or-later, benchmark plugin only) |

## Reproduce (Ubuntu 24.04)

```sh
sudo apt-get install -y gcc-arm-none-eabi libnewlib-arm-none-eabi qemu-system-arm mosquitto libglib2.0-dev
pip install -e "..[mqtt-demo]" paho-mqtt   # the repo itself, for the server role
cd firmware
sh fetch_deps.sh

make all-checks      # everything below
make host-kat        # same KATs natively (x86-64) - quick debugging
make qemu-kat        # KATs on Cortex-M4 under QEMU (exit code 0 = all pass)
make qemu-kat-m3     # KATs on Cortex-M3 under QEMU
make bench           # instruction counts + stack per operation (Cortex-M4)
make size            # flash/RAM of a device-only image, per component
make e2e             # live session over MQTT, then the impostor (wrong PSK) run
```

## Results (2026-12-07, session wire format of v0.6.0, gcc 13.2.1 `-Os`, QEMU 8.2.2)

**Correctness** - `make qemu-kat` / `qemu-kat-m3` / `host-kat`: **50/50 PASS on each**:
- 25/25 NIST ACVP ML-KEM-768 keyGen vectors (`ek` byte-exact) from the repo's `ml_kem_keygen.json`
- 3/3 X-Wing draft vectors: keygen, **deterministic encapsulation** (ct + ss byte-exact), decapsulation
- 4/4 X-Wing session vectors from `pqchannel_session_v1.json` (no auth, PSK, signed, PSK without clock):
  `key_id` = SHA-256(public key)[:4] checked, hello decapsulated + HPKE re-derived -> k_up/k_down and the
  derived session id equal, hello tag verified, all 5 messages per vector
  decrypted and re-encrypted byte-exact, replay refused, tampered message refused.
  Not covered: the ML-KEM-only and X25519-only vectors (port is X-Wing only), and the device signature in the
  signed vector (signing is not ported; keys/tag/messages of that vector are checked).
- Negative control: corrupting one byte of an X-Wing `ss` in kat.txt -> 2 FAIL, exit code 1.

**Live session** - `make e2e`: PASS. Hello built on the emulated M4 (1,171 B) accepted by the repo's
`SessionServer` with `authenticated=True`; 3 readings (54 B on the wire each) decrypted; server command decrypted
on the device; replayed command rejected by the device; ack decrypted by the server; spy on `#` saw 6 messages
and no plaintext. Impostor run (`--bad-psk`): server rejects the hello (`hello rejected`).

**Cost on Cortex-M4** (`make bench`; instructions counted by QEMU, *not cycles*; stack by painting):

| operation | instructions | stack high-water (B) |
|---|---:|---:|
| ML-KEM-768 keypair (derand) | 835,755 | 11,620 |
| ML-KEM-768 encaps (derand) | 960,339 | 14,780 |
| ML-KEM-768 decaps | 1,177,783 | 15,916 |
| X25519 scalar mult (Monocypher) | 1,241,567 | 724 |
| **X-Wing encaps (device side)** | 3,459,732 | 14,876 |
| X-Wing decaps (server side, for reference) | 4,540,117 | 16,140 |
| **pqs_connect, PSK (whole hello, incl. key_id hash)** | **3,780,467** | **14,988** |
| pqs_seal 32 B payload | 16,898 | 784 |
| pqs_seal 256 B payload | 54,796 | 784 |
| pqs_open 32 B payload | 17,119 | 792 |

Cross-check: pqm4 (real STM32 board, 24 MHz) reports ML-KEM-768 `clean` = 988,722 / 1,138,225 / 1,387,984 cycles
and 10,248 / 13,384 / 14,480 B stack. Our instruction counts are ~15 % below those cycle counts, which fits a
CPI of ~1.2 on a Cortex-M4; stacks agree within ~1.5 KB. pqm4's `m4fstack` ML-KEM-768 needs only ~2.8 KB stack
and ~650 k cycles - the obvious upgrade for small MCUs.

**Size** (`make size`, device-only image, `--gc-sections`): **26.1 KB flash** total, of which ML-KEM-768 + SHA3
7.2 KB, mbedTLS SHA-256/HMAC/AES-GCM 9.6 KB, Monocypher X25519 5.1 KB, protocol 2.2 KB, libc 1.5 KB.
RAM: 2.9 KB static (probe buffers) + **~15 KB peak stack** during the hello. Live device run peak stack: 15,552 B.

## Plugging in another device implementation (the C/asm port)

Two options:
1. Implement `port/pqs.h` (same function names) and build `fw/kat_main.c`, `fw/bench_main.c`, `fw/device_main.c`
   against it: all checks and the e2e test then run unchanged. The ACVP check calls mlkem-native's
   `mlkem_keypair_derand`; provide a 1-line shim if the port uses another ML-KEM.
2. Produce any binary (host or Cortex-M ELF) that reads `build/kat.txt` (format at the top of `fw/kat_main.c`),
   prints `RESULT pass=N fail=M` and exits 0 on success; for the live test, speak the UART line protocol
   documented at the top of `fw/device_main.c`.

## Fidelity limits (read before quoting numbers)

- QEMU is functionally accurate but **not cycle accurate**: no pipeline, flash wait states, caches or bus timing.
  Instruction counts are a proxy; cycles and energy need real hardware.
- Emulated RAM is plentiful; the linker script caps RAM at 256 KB and reports stack by painting.
- No TRNG in QEMU: the bridge sends 72 random bytes over UART. A real device must use its TRNG.
- mbedTLS AES is table-based (not constant-time on MCUs with caches); mlkem-native C and Monocypher are
  constant-time by design. Consider a bitsliced AES or the MCU's AES engine for production.
- Networking is UART-to-MQTT through a host bridge (like a device behind a serial modem/gateway), not an
  on-device TCP/IP + MQTT stack.
