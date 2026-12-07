# pqchannel-c: the device side of pqchannel sessions, in portable C

A C99 implementation of the **device** end of the pqchannel session protocol v1
([docs/PROTOCOL_SESSION.md](../docs/PROTOCOL_SESSION.md)), for microcontrollers (Cortex-M4/M33,
RISC-V, ESP32) that talk to the Python `pqchannel.session.SessionServer` through MQTT, CoAP,
LoRaWAN or any other transport. The wire format is byte-for-byte the one `session.py` produces.

Status: **prototype, not externally reviewed**, no side-channel evaluation on real hardware (see
[Limitations](#limitations)).

| | |
|---|---|
| KEMs | X-Wing (X25519 + ML-KEM-768, scheme 0x14, default), ML-KEM-768 (0x02), ML-KEM-1024 (0x03), DHKEM-X25519 (0x04, classical only; the Python `SessionServer` refuses such keys unless `allow_classical=True`, tests only) |
| HPKE suite | KEM of the key, HKDF-SHA256, AES-256-GCM (RFC 9180), `mode_base` or `mode_psk` |
| Device auth | none, or per-device PSK (RFC 9180 `mode_psk`, `psk_id = device_id`) |
| Clock | Unix timestamp in the hello, or 0 for devices without a clock |
| Hello | 25 + len(device_id) + enc + 16 bytes (X-Wing, id "meter-0042": 1171 bytes); wire format of pqchannel v0.6.0 |
| Message | payload + 34 bytes |
| Memory | no heap, no stdio; `pqc_session` is 104 bytes, caller-allocated |

Not supported: signed hellos (Ed25519 + ML-DSA). On microcontrollers **the PSK is the device
authentication mechanism**: 32 random bytes per device, ideally in a secure element / protected
flash, with the server keeping `device_id -> PSK`. The device never decapsulates and never signs.

## API

One header, [`include/pqchannel.h`](include/pqchannel.h):

```c
#include "pqchannel.h"

static int trng(void *ctx, uint8_t *out, size_t len);     /* your hardware RNG, return 0 = ok */

pqc_session s;                                             /* 104 bytes, anywhere you like */
uint8_t hello[PQC_HELLO_LEN(PQC_ENC_LEN_XWING, 10)];       /* or PQC_HELLO_MAX_LEN */
size_t hello_len, n;
int rc;

rc = pqc_session_connect(&s, server_pk, server_pk_len,     /* pinned key, pqchannel format */
                         (const uint8_t *)"meter-0042", 10,
                         device_psk, 32,                   /* or NULL, 0 */
                         unix_time,                        /* or 0 without a clock */
                         trng, NULL, hello, sizeof hello, &hello_len);
publish("dev/meter-0042/hello", hello, hello_len);

rc = pqc_session_seal(&s, payload, payload_len, topic, topic_len, out, sizeof out, &n);   /* up */
rc = pqc_session_open(&s, msg, msg_len, topic, topic_len, plain, sizeof plain, &n);      /* down */
pqc_session_wipe(&s);                                      /* zeroizes keys and counters */
```

| Function | |
|---|---|
| `pqc_session_connect` | parse + check the server key, pick a random 8-byte hello nonce, put `key_id = SHA-256(server_pk)[:4]` in the hello, HPKE-encapsulate, derive `k_up` / `k_down` and the session id (`Export("pqchannel session id", 8)`), write the hello (with its key-confirmation tag) |
| `pqc_session_seal` | device -> server message, counters 1, 2, ... (0 was the hello tag); `PQC_ERR_LIMIT` after 2^48 |
| `pqc_session_open` | server -> device message: version / direction / session id / counter checks, 64-message replay window (same rules as `session.py`), then AES-GCM |
| `pqc_session_wipe` | zeroize (always safe) |
| `pqc_server_key_info`, `pqc_hello_len` | inspect a key, size buffers |
| `pqc_session_id`, `pqc_session_size`, `pqc_strerror` | helpers (`pqc_strerror` needs no stdio) |

Error codes are negative `PQC_ERR_*` values: `ARG`, `KEY` (bad header / length / ML-KEM modulus
check / X25519 low-order point), `UNSUPPORTED` (e.g. MLKEM1024-P384 keys), `BUFFER` (`*out_len`
gets the size needed), `RNG`, `STATE`, `LIMIT`, `MALFORMED`, `AUTH`, `REPLAY`. Like `session.py`,
`open` checks the replay window *before* authenticating, a failed `open` changes no state, and
`REPLAY` is harmless for at-least-once transports (MQTT QoS 1 redelivery). The application
`aad` (e.g. the MQTT topic) must match on both sides. In-place use: `payload == out + 18` for
`seal`, `out == msg + 18` for `open`. A session must not be used by two threads at once.

## Building

Host (Linux / macOS, gcc or clang; Python 3 with this repository's test dependencies for the
interop tests):

```sh
make -C c              # build/libpqchannel.a, build/libpqchannel.so, test programs, example
make -C c test         # C known-answer + unit tests, then pytest c/tests (live interop with Python)
make -C c asan         # clang -fsanitize=address,undefined build of the C tests (build-asan/)
make -C c stack        # peak stack per API call on this host
make -C c cortex-m     # compile every source for Cortex-M4, freestanding (zig cc), sizes per object
make -C c cortex-m-link   # link a minimal bare-metal firmware with --gc-sections, print its size
./c/build/device_demo  # hello size and per-message overhead
```

Our sources build with `-std=c99 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wcast-qual
-Wstrict-prototypes` (gcc 13, clang 18); vendored code with `-std=c99 -Wall`. The library uses
only `<stdint.h>`, `<stddef.h>`, `<string.h>` and, at link time, `memcpy` and `memset`.

### Cortex-M / RISC-V / ESP32

There is no build system to learn: compile `src/*.c` plus the vendored files listed in
`Makefile` (`TP_SRC`) with your toolchain, add the include paths, link `libc`'s (or your own)
`memcpy` / `memset`.

```sh
# arm-none-eabi-gcc (newlib provides string.h)
arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -Os -std=c99 -ffunction-sections -fdata-sections \
  -DPQC_CONFIG_DEVICE_ONLY -DBR_LE_UNALIGNED=0 -DBR_BE_UNALIGNED=0 \
  -Ic/include -Ic/src -Ic/third_party/mlkem-native/mlkem -Ic/third_party/bearssl/inc -Ic/third_party/bearssl/src \
  -c <file>.c        # for each file; link with -Wl,--gc-sections

# zig cc (pip install ziglang), no C library headers at all: c/port/freestanding/string.h
python -m ziglang cc -target thumb-freestanding-eabi -mcpu=cortex_m4 -Os -ffreestanding \
  -fno-unwind-tables -isystem c/port/freestanding ...same -D / -I... -c <file>.c
# RISC-V: -target riscv32-freestanding-none -mcpu=generic_rv32+m   ESP32-C3: same; ESP32 (Xtensa): ESP-IDF component
```

Configuration macros (all optional):

| Macro | Effect |
|---|---|
| `PQC_CONFIG_DEVICE_ONLY` | leave out ML-KEM keygen / decapsulation and the test helpers (use for firmware) |
| `PQC_CONFIG_NO_MLKEM1024` | leave out ML-KEM-1024 |
| `PQC_CONFIG_NO_X25519_ONLY` | leave out the classical-only DHKEM-X25519 scheme |
| `PQC_CONFIG_FIPS202_X4` | use mlkem-native's 4-way batched Keccak for matrix sampling (default is serial: `MLK_CONFIG_SERIAL_FIPS202_ONLY`, ~3 KB less stack, faster on scalar MCUs) |
| `PQC_X25519_M15` | X25519 with 15-bit limbs, for cores without a constant-time 32x32->64 multiplier (Cortex-M0/M0+/M3) |
| `PQC_CONFIG_BURN_STACK=0` | do not scrub the stack after each call (see below); `PQC_BURN_CONNECT`, `PQC_BURN_MESSAGE`, `PQC_BURN_X25519` set the sizes |
| `PQC_PORT_CUSTOM_SHA256`, `PQC_PORT_CUSTOM_AESGCM`, `PQC_PORT_CUSTOM_X25519` | use your own (e.g. hardware) primitive, see below |

### Exact vendored versions and ML-KEM configuration

* mlkem-native `v2.1.0`, commit `4d69d6b0358e678e3a694ea1bb8404a41770f68e`, portable C backend
  only (no `MLK_CONFIG_USE_NATIVE_BACKEND_ARITH` / `_FIPS202`, no `src/native` files vendored).
* Set in `src/pqc_mlkem.c` (vendored `mlkem_native_config.h` unmodified):
  `MLK_CONFIG_MULTILEVEL_BUILD`, `MLK_CONFIG_MULTILEVEL_WITH_SHARED` (768) / `_NO_SHARED` (1024),
  `MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS`, `MLK_CONFIG_NAMESPACE_PREFIX=pqc_mlk`,
  `MLK_CONFIG_INTERNAL_API_QUALIFIER=static`, `MLK_CONFIG_NO_RANDOMIZED_API`,
  `MLK_CONFIG_SERIAL_FIPS202_ONLY` (unless `PQC_CONFIG_FIPS202_X4`), and with
  `PQC_CONFIG_DEVICE_ONLY` also `MLK_CONFIG_NO_KEYPAIR_API` + `MLK_CONFIG_NO_DECAPS_API`.
* Firmware flags used for the numbers below: `-target thumb-freestanding-eabi -mcpu=cortex_m4
  -Os -ffreestanding -fno-unwind-tables -fno-asynchronous-unwind-tables -ffunction-sections
  -fdata-sections -DPQC_CONFIG_DEVICE_ONLY -DBR_LE_UNALIGNED=0 -DBR_BE_UNALIGNED=0`, link
  `-nostdlib -Wl,--gc-sections` (see `Makefile`, targets `cortex-m`, `cortex-m-link`).
* BearSSL commit `7bea48e5e850ab4cafbe68d3765cdaba13a86d6f` (see `third_party/README.md`).

### Benchmarks and deterministic runs

Everything non-deterministic is injected by the caller: randomness only through the `rng`
callback of `pqc_session_connect`, time only through its `timestamp` argument (the library never
reads a clock). A benchmark shim can pass a fixed-stream RNG and a constant timestamp and call
`connect` / `seal` / `open` through `pqchannel.h` alone; the device vectors in
`tests/kat/device_hello_v1.json` show the exact RNG byte stream per scheme. Use a fixed RNG only
for benchmarks and tests.

### Hardware acceleration hook

[`include/pqchannel_port.h`](include/pqchannel_port.h) declares the three classical primitives
the protocol code calls: `pqc_port_sha256_{init,update,final}`, `pqc_port_aes_gcm` (in-place, two
AAD pieces, constant-time tag check) and `pqc_port_x25519`. Define `PQC_PORT_CUSTOM_*` and provide
them to use STM32 CRYP/HASH, Nordic CC3xx, ESP32 AES/SHA, a secure element, etc.; the default
BearSSL code is then not compiled. `make -C c test` checks a port against all vectors. ML-KEM /
SHA-3 stay in software (mlkem-native also has hooks for a custom FIPS 202 / Keccak accelerator:
`MLK_CONFIG_FIPS202_CUSTOM_HEADER`).

## Size and memory

Cortex-M4, `zig cc -Os` (clang 19), `-DPQC_CONFIG_DEVICE_ONLY`:

| | text | rodata |
|---|---|---|
| all objects compiled (`make cortex-m`, incl. both X25519 variants) | 26.8 KB | 2.6 KB |
| linked firmware, `--gc-sections`, all four KEMs (`make cortex-m-link`) | 20.4 KB | ~1.2 KB |
| linked firmware, X-Wing + ML-KEM-768 only (`-DPQC_CONFIG_NO_MLKEM1024 -DPQC_CONFIG_NO_X25519_ONLY`) | 18.3 KB | ~1.2 KB |

Of which mlkem-native ~8.4 KB (ML-KEM-768 + 1024 + Keccak), X25519 (m31) 3.2 KB, AES-ct + GHASH 3 KB, SHA-256 1.7 KB, our code
~4.3 KB. No `.data` / `.bss` in the library.

RAM: `pqc_session` 104 bytes; the hello buffer (1171 bytes for X-Wing with a 10-byte id); one
message buffer of payload + 34 bytes. **Stack** (measured on x86-64 with `make stack`, ML-KEM
frames are arrays of `int16_t` and about the same on 32-bit targets; confirm on your MCU):

| call | peak stack |
|---|---|
| `pqc_session_connect`, X-Wing or ML-KEM-768 | ~16 KB |
| `pqc_session_connect`, ML-KEM-1024 | ~22 KB |
| `pqc_session_connect`, DHKEM-X25519 | ~3 KB |
| `pqc_session_seal` / `pqc_session_open` | ~2.5 KB (1.6 KB without stack scrubbing) |

Connect is dominated by ML-KEM encapsulation (mlkem-native keeps the 3x3 matrix A and the noise
vectors on the stack). Run it from a task with a 20 KB stack (24 KB with ML-KEM-1024), or once at boot from `main`. If that
is too much, mlkem-native's `MLK_CONFIG_CUSTOM_ALLOC_FREE` can move its large buffers to a static
arena (not wired up here). Connect is a one-off per session; seal/open are cheap.

## RNG requirements

`pqc_rng_fn` must return bytes from a **cryptographically secure** source: the MCU's hardware
TRNG (after its health tests), or a DRBG (e.g. CTR_DRBG / HMAC_DRBG) seeded from it. Never
`rand()`, a fixed seed, a counter or uninitialised RAM: a predictable RNG reveals the session keys
to anyone who records the hello. It is called twice per connect (8 bytes hello nonce, then 64
bytes for X-Wing / 32 for ML-KEM and X25519) and never by seal/open. A non-zero return aborts the
connect with `PQC_ERR_RNG`.

## Security notes

* Secrets (KEM randomness, shared secret, HPKE secrets, session keys, PSK-derived values) are
  handled with constant-time code: no secret-dependent branches or table lookups in our code;
  bitsliced AES; constant-time GHASH, X25519 and ML-KEM in the vendored code. Comparisons of
  public values (header bytes, session id, counters) are ordinary.
* Temporaries are zeroized with a `memset` called through a volatile function pointer;
  `pqc_session_wipe` zeroizes the session. A failed connect zeroes the hello once randomness or keys
  were used (argument, key and buffer-size errors return before anything is written). `open` decrypts
  into the output buffer before checking the tag and wipes it if the tag fails; malformed, replayed
  and too-small-buffer messages are rejected before anything is written. The
  vendored BearSSL code does not clear its stack frames, so after each call the library scrubs
  the stack area below it (`PQC_CONFIG_BURN_STACK`, best effort: C gives no guarantee about where
  the compiler keeps copies). mlkem-native zeroizes its own intermediates.
* The server public key is checked as FIPS 203 requires (ML-KEM modulus check, `PQC_ERR_KEY`)
  and all-zero X25519 results are rejected, like `pyca/cryptography` does on the server.
* Reboot = new session (counters live in RAM, a counter is never reused under a key). Keep the
  PSK out of logs and core dumps; on parts with a secure element, keep it there.
* Same protocol limits as the Python side (no forward secrecy against later theft of the
  server's KEM key; metadata visible to the broker; `timestamp=0` weaker replay protection of
  hellos across server restarts), see the protocol document.

## Tests

* `tests/test_kat.c` reproduces, byte for byte, every applicable vector in `tests/kat/`:
  - `pqchannel_session_v1.json` (all 6; the signed one without its signature): `k_up` / `k_down`
    from the hello and `server_sk` (decapsulation via test-only helpers), the hello tag, every up
    message re-sealed exactly, every down message opened, then replay -> `REPLAY`, tamper / wrong
    aad -> `AUTH`. Those hellos were made with fresh randomness, so the device side cannot
    regenerate them; therefore also:
  - `c/tests/kat/device_hello_v1.json` (6 vectors: X-Wing none / PSK / PSK + no clock, ML-KEM-768,
    ML-KEM-1024, X25519): the recorded RNG stream makes `pqc_session_connect` reproduce each
    hello exactly; the Python `SessionServer` accepts the same vectors (`test_interop.py`).
    Regenerate only on a wire-format change: `python c/tests/gen_device_kat.py`.
  - `xwing.json` (3): keygen, `EncapsulateDerand` with the vector's `eseed` -> `ct`, `ss`; decap.
  - `hpke_rfc9180_x25519.json`: the 6 HKDF-SHA256 vectors (AES-128-GCM, AES-256-GCM,
    export-only; base and PSK mode): DeriveKeyPair, Encap, KeySchedule, Seal, Export.
  - NIST ACVP `ml_kem_ek_check.json` (20, through `pqc_session_connect`) and `ml_kem_keygen.json` (50).
* `tests/test_unit.c`: argument / key / buffer / RNG errors, counter limit, in-place use,
  malformed messages, and 20 000 random counters through the replay window against a direct port
  of `session.py`'s `_Window`.
* `tests/test_interop.py` (pytest + ctypes): the C device against the Python `SessionServer` for
  4 KEMs x {no auth, PSK} x {timestamp, no clock}: messages both ways, tamper / wrong aad /
  replay rejected on both sides, 400 reordered / duplicated down messages and 300 up messages
  across the window, wrong / missing / unknown PSK, stale timestamp, modified hello, wrong server key.
* [`qemu/`](qemu/README.md): the KAT and unit tests as bare-metal firmware on emulated Cortex-M4 and
  Cortex-M3, and a live session from the emulated device over UART and MQTT to the Python server
  (`make -C c/qemu all-checks`).

## Limitations

* Prototype; not externally reviewed. No side-channel (timing / power / EM) evaluation on real
  hardware; constant-time behaviour is by construction of the code, not measured.
* No signed hellos; no server side; no ML-KEM decapsulation in device builds.
* The BearSSL files come from a GitHub mirror of bearssl.org (see `third_party/README.md`).
* Stack: ~16 KB for an X-Wing connect (see above).
* Fault attacks, secure storage of the PSK and of the pinned server key, and RNG quality are the
  integrator's responsibility.

License: Apache-2.0 (our code); vendored code under its own permissive licenses
([third_party/README.md](third_party/README.md)).
