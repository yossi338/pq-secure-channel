# Benchmarks

Reproducible benchmarks for `pq-secure-channel`: the Python package on the server, gateway or a
Linux device, and C code on emulated microcontrollers (Cortex-M4 and RV32IMC) plus host-native.

```sh
pip install -r bench/requirements.txt
python bench/run_all.py            # full run, about 3 minutes -> bench/results/*.json, bench/RESULTS.md
python bench/run_all.py --quick    # CI smoke run (~30 s) -> bench/results/quick/ (not committed)
```

`run_all.py` exits non-zero if any correctness check fails (see [Validation](#validation)). Parts can
be run alone: `python bench/python_bench.py [--quick] [--skip edge,ohttp]`,
`python bench/mcu/run_mcu.py [--targets mlkem768] [--arches cortex-m4] [--profiles O2,Os]`,
`python bench/report.py` (re-renders RESULTS.md from the JSON).

Third-party C sources are fetched on demand by `bench/mcu/fetch_deps.py`, pinned to an exact
commit and verified after checkout (currently mlkem-native v2.1.0,
`4d69d6b0358e678e3a694ea1bb8404a41770f68e`), into `bench/third_party/` which is not committed.

## Layout

| path | what |
|---|---|
| `python_bench.py` | Python package: session hello / messages, KEM + HPKE envelope, signatures, OHTTP, edge tunnel |
| `mcu/harness.py` | Unicorn runner: loads a freestanding ELF, calls functions, counts instructions, measures peak stack |
| `mcu/build.py` | zig cc builds (Cortex-M4, RV32IMC) and host-native builds; code / RAM size from ELF + linker map |
| `mcu/targets.py` | benchmark targets (sources, defines, independent checks); add the C SDK here |
| `mcu/shims/*.c` | one shim per target: the measured operations, with fixed inputs, and the outputs to compare (`pqchannel_c.c`: the device SDK) |
| `mcu/rt/` | freestanding runtime (`memcpy` & co, `<string.h>`), linker script, shim contract, host runner |
| `mcu/run_mcu.py` | builds + emulates + validates + host-times all targets -> `results/mcu.json` |
| `report.py`, `run_all.py` | Markdown rendering, one-command driver |

## Method: Python package

* Timer `time.perf_counter_ns`; warm-up (>= 30 ms) before each case; the garbage collector is
  disabled while sampling; one thread.
* Repeatable operations are sampled for >= 1 s (0.08 s in `--quick`) and >= 50 samples. Operations
  faster than ~20 us are timed in batches (batch size recorded in the JSON; the per-operation value is
  the batch mean, so p95 of very fast operations is the p95 of batch means).
* Operations that cannot be repeated on the same input because of replay protection (server
  `accept` of a hello, `open` of a message) are timed one call per fresh input (400 inputs, 60 in
  `--quick`), prepared beforehand.
* Reported: median and p95 (us), operations/s from the median, MB/s for messages (payload bytes /
  median time).
* Session cases: X-Wing, ML-KEM-768, ML-KEM-1024; device auth none / PSK (and, for X-Wing, a hybrid
  Ed25519 + ML-DSA-65 signature). "device: create hello" is `DeviceSession.connect` (encapsulation,
  key schedule, key-confirmation tag); "server: accept hello" is `SessionServer.accept` (parse,
  decapsulation, tag check, session table insert). Messages use one X-Wing session; "server open"
  goes through `SessionServer.open` (session lookup + replay window + AES-GCM).
* OHTTP: (a) the encapsulation round trip in-process: client `encapsulate_request` of a BHTTP
  request with a 256-byte body, gateway `decapsulate_request`, response encapsulation, client
  decapsulation - the cryptographic cost per request; (b) a full request through the real gateway
  app (`create_ohttp_gateway_app`) with the real `OHTTPClient`, in-process through Starlette's
  `TestClient` (no sockets), next to a plain request to the same upstream app through the same
  client as baseline. (b) is dominated by ASGI/test-client overhead: read the difference, not the
  absolute number.
* Edge tunnel: `EdgeWrap` -> `EdgeUnwrap` -> a sink over localhost TCP in one asyncio loop, 64 MiB
  per run (median of 3), next to the same transfer directly to the sink. Both ends of the tunnel
  share one core, so this is a lower bound for a real deployment where wrap and unwrap run on
  different machines.

## Method: C on emulated microcontrollers

* **Toolchain**: `zig cc` (clang/LLVM) for `thumb-freestanding-eabi -mcpu=cortex_m4 -mfloat-abi=soft`
  (ARMv7E-M Thumb-2) and `riscv32-freestanding-none -mcpu=generic_rv32+m+c` (RV32IMC), with
  `-std=c99 -ffunction-sections -fdata-sections -fomit-frame-pointer`, profiles `-O2` (speed) and
  `-Os` (size; zig maps `-O3` to the same pipeline as `-O2`). Linked with zig's `ld.lld`,
  `--gc-sections`, no libc and no compiler-rt (the link fails if code needs them): a 50-line
  `rt/runtime.c` provides `memcpy`/`memset`/`memmove`/`memcmp`/`strlen` and the ARM EABI `__aeabi_mem*` helpers (simple byte loops).
* **Memory map** (`rt/link_mcu.ld`): flash 1 MiB at `0x08000000`, RAM 512 KiB at `0x20000000`. No
  vector table or startup code: the runner copies loadable segments to their run addresses (`.data`
  straight to RAM), zeroes `.bss`, sets SP to the top of RAM, sets LR/ra to a trap page and starts
  the function; emulation stops when the PC reaches the trap page. No heap (no `malloc`).
* **Shims** (`rt/bench_shim.h`): a target is driven by a shim that lists its operations (no-argument
  functions on fixed, deterministic inputs held in static buffers) and its outputs. The emulator
  runs every op once, in order, in one machine (state carries over, e.g. keypair -> encaps ->
  decaps); the host runner (`rt/host_main.c`) runs the same shim natively, prints the outputs, and
  times every op (warm-up, batches of >= 20 us, median and p95).
* **Executed instructions**: counted with a Unicorn basic-block hook plus an instruction-length
  decode of each block (Thumb-2 16/32-bit, RISC-V compressed/32-bit). On Thumb, the instructions of
  an IT block are counted whether or not their condition holds (as they occupy the M4 pipeline).
* **Peak stack**: the free RAM between `.bss` and the top of RAM is painted with a 32-bit pattern
  before each op; afterwards the lowest overwritten word gives the high-water mark. This is the
  stack of the op alone (keys, ciphertexts and buffers are static in the shim and appear in `.bss`).
* **Code size**: from the linked ELF and the ld.lld map: `.text`/`.rodata`/`.data`/`.bss` of the image,
  split per group (library / shim / runtime) and per function (`-ffunction-sections`), plus section
  sizes of each object before garbage collection (`results/mcu.json`).
* **Static RAM**: `.data` + `.bss` of the image. For mlkem-native both are zero in the library; the
  `.bss` shown is the shim's key / ciphertext buffers.
* **Rough Cortex-M4 time**: instructions x 1.3 cycles/instruction, at 64 MHz and 168 MHz. The 1.3
  is an assumption (loads/stores take 2 cycles, taken branches 2-4, most data processing 1); it is
  not measured. It is shown only to give an order of magnitude and is labelled as such everywhere.
  No estimate is given for RV32 (RV32 cores range from ~1 to several cycles/instruction).

## Validation

Every run checks, and `run_all.py` fails on any mismatch:

1. **Emulation correctness**: all outputs of every emulated build (both arches, all profiles) are
   byte-identical to the host-native build of the same shim and inputs.
2. **Independent reference**: for ML-KEM-768, OpenSSL (via pyca/cryptography) derives the same
   public key from the same 64-byte seed and decapsulates the emulated ciphertext to the same shared
   secret.
3. **Instruction counter**: the fast block counter is re-run against Unicorn's per-instruction hook
   for every op of up to 2 M instructions (the slow hook costs ~1 s per million)
   (RV32: identical counts required; Thumb: the per-instruction hook does not fire for IT-block
   instructions whose condition fails, so `0 <= block - per_instruction <= IT-conditional` is
   required). Stack and return values must match.
4. **pqchannel-c**: device KATs and the Python `SessionServer`, see below.
5. **Known-cost self-test** (`shims/harness_selftest.c`): 1000 NOPs in inline assembly must count
   1000-1004 instructions (NOPs + return), a function writing a 4096-byte stack buffer must show
   4096-4160 bytes of stack, and a 64-bit arithmetic mix must equal the host result.
6. All op return codes are 0.

The ML-KEM-768 numbers are further compared with published Cortex-M4 measurements from pqm4 in
RESULTS.md (orientation only: different implementation and compiler, real cycles).

## Limitations

* **Instruction counts are not cycles.** Unicorn (QEMU TCG) is not cycle-accurate: no pipeline,
  no flash wait states (an STM32F4 at 168 MHz runs flash with 5 wait states, partly hidden by the ART
  accelerator), no caches, no bus contention. For this kind of integer code a Cortex-M4 needs
  roughly 1.1-1.5 cycles per instruction at zero wait states (an expectation, not measured here);
  pqm4's real-hardware numbers are measured at 24 MHz specifically to avoid wait states.
* Instruction counts depend on the compiler (here clang via zig cc; vendor builds usually use
  arm-none-eabi-gcc) and its version and flags. The simple `memcpy`/`memset` in `rt/runtime.c` are
  slower than newlib-nano/picolibc for large copies.
* RV32IMC numbers are for the ISA only; real cores differ widely (single-issue in-order cores
  take ~1-1.5 cycles/instruction, some microcontrollers much more with flash wait states).
* No energy, no power, no timing side-channel assessment (constant-time behaviour is not tested).
* Stack painting misses a deepest word that happens to be written with the paint pattern
  (0x5AA5C33C) - practically never, and only ever under-reports by 4 bytes per such word.
* The "Python on a Linux device" figures are measured on this x86-64 host, not on device-class
  hardware; an ARM single-board computer is several times slower.
* The C library's AES-GCM and X25519 are portable constant-time C (BearSSL); hardware AES / an
  assembly X25519 through `pqchannel_port.h` would change the M4 numbers substantially. Neither is
  measured here.
* Host results (Python and host-native C) are specific to this machine, its CPU frequency scaling
  and noisy neighbours (the published results come from a 2-vCPU cloud VM: medians are fairly stable
  run to run, p95 is not). Compare numbers from the same run.
* The Python OHTTP full-gateway number is in-process ASGI, not network; the edge tunnel runs both
  ends on one core.

## C device SDK (`pqchannel-c`)

Targets (`mcu/targets.py`), all built from the source list in `c/Makefile` (`OUR_SRC`, `TP_SRC`)
with the firmware flags of `c/README.md` (`-ffreestanding -DPQC_CONFIG_DEVICE_ONLY
-DBR_LE_UNALIGNED=0 -DBR_BE_UNALIGNED=0`) plus the common flags above:

| target | configuration | used for |
|---|---|---|
| `pqchannel-c` | all four KEMs, defaults (serial Keccak, stack scrubbing on) | instructions, stack, host timing, per-function profile, size |
| `pqchannel-c-min` | `PQC_CONFIG_NO_MLKEM1024 PQC_CONFIG_NO_X25519_ONLY` (X-Wing + ML-KEM-768) | size |
| `pqchannel-c-noburn` | `PQC_CONFIG_BURN_STACK=0` | stack the code needs without the scrubbing |

The shim (`mcu/shims/pqchannel_c.c`) uses only `pqchannel.h`. Its inputs are generated into
`bench/.build/pqchannel-c-gen/pqc_bench_vectors.h` from `c/tests/kat/device_hello_v1.json`
(server keys, device ids, PSKs, timestamps, the recorded RNG streams replayed by the RNG callback);
ML-KEM-768 without PSK reuses the PSK vector's key and RNG. Down messages for `open_*` are sealed
by the Python `SessionServer` for the X-Wing + PSK KAT hello. Ops: `connect_*` (X-Wing and
ML-KEM-768 with/without PSK, ML-KEM-1024 + PSK, DHKEM-X25519), then `seal_{16,64,256,1024}` and
`open_{16,64,256,1024}` on the X-Wing + PSK session. Each `open_*` first restores a snapshot of the
session (empty replay window) so it can be repeated; `session_restore` measures that copy alone.

Extra checks for these targets: every hello with a KAT equals it byte for byte; the Python
`SessionServer` accepts every hello (also ML-KEM-768 without PSK, which has no KAT), opens every
sealed message to the expected payload; the device's opened plaintexts equal what Python sealed.

Derived figures in RESULTS.md: linked library size = the pqchannel-c, mlkem-native, BearSSL and
runtime groups of the linker map (`--gc-sections`, the shim and its buffers excluded); "device
session cost" = `connect_xwing_psk` + N x `seal_64` (instructions add up exactly; the time columns
use the rough factor); the C-on-M4 vs Python comparison puts the emulated M4 count next to C and
Python measured on this host. The per-function profile attributes each executed basic block to the
function that contains it (inlined code counts for its caller).

## Adding a target

Write a shim (`rt/bench_shim.h`): one no-argument op per measured call on fixed inputs, outputs to
compare; add a factory to `TARGETS` in `mcu/targets.py` (sources, include dirs, defines, optional
`prepare` hook to generate inputs and an independent check). Ops that change state a repeat would
invalidate set `BENCH_NOREPEAT` or restore their state inside the op; ops that only prepare state
set `BENCH_SETUP` and are not reported.
