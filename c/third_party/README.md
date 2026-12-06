# Vendored third-party code

Only the files pqchannel-c compiles are vendored. **None of them is modified**; all configuration
is done from outside (macros in `c/src/pqc_mlkem.c` and `c/Makefile`). To update, copy the same
file list from the new upstream revision and re-run `make -C c test asan cortex-m`.

## mlkem-native (ML-KEM-768 / ML-KEM-1024, FIPS 202)

| | |
|---|---|
| Source | https://github.com/pq-code-package/mlkem-native |
| Version | tag `v2.1.0`, commit `4d69d6b0358e678e3a694ea1bb8404a41770f68e` |
| License | Apache-2.0 OR ISC OR MIT (`mlkem-native/LICENSE`); pqchannel uses it under Apache-2.0 |
| Files | `mlkem/mlkem_native.{c,h}`, `mlkem/mlkem_native_config.h`, `mlkem/src/*.{c,h,inc}`, `mlkem/src/fips202/*.{c,h}` |
| Not vendored | `mlkem/src/native/**` and `mlkem/src/fips202/native/**` (AArch64 / x86-64 / RISC-V / PPC / MVE assembly backends), tests, proofs |

Build configuration (see `c/src/pqc_mlkem.c`): single compilation unit including `mlkem_native.c`
twice (768 with the shared FIPS 202 code, then 1024 without it: `MLK_CONFIG_MULTILEVEL_BUILD`,
`MLK_CONFIG_MULTILEVEL_WITH_SHARED` / `_NO_SHARED`, `MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS`),
`MLK_CONFIG_NAMESPACE_PREFIX=pqc_mlk`, `MLK_CONFIG_INTERNAL_API_QUALIFIER=static`,
`MLK_CONFIG_NO_RANDOMIZED_API` (randomness comes from the pqchannel RNG callback via
`enc_derand`, so no global `randombytes()`), and with `PQC_CONFIG_DEVICE_ONLY`
`MLK_CONFIG_NO_KEYPAIR_API` + `MLK_CONFIG_NO_DECAPS_API`. No `MLK_CONFIG_USE_NATIVE_BACKEND_*`:
the portable C backend is used on every target. On GCC/clang mlkem-native uses an
architecture-independent empty inline-asm statement as value barrier and for `mlk_zeroize`.
Why: C90, the C core is formally verified with CBMC (memory safety, type safety, absence of
UB) and the arithmetic with HOL-Light for some backends; maintained under PQCA / Linux Foundation;
zeroizes its secret intermediates; constant-time by design and tested for it upstream.

## BearSSL subset (SHA-256, AES-CTR, GHASH, X25519)

| | |
|---|---|
| Source | https://www.bearssl.org/git/BearSSL (upstream, by Thomas Pornin). Fetched through the GitHub mirror https://github.com/status-im/BearSSL (branch `master`), because bearssl.org was not reachable from the build environment |
| Version | commit `7bea48e5e850ab4cafbe68d3765cdaba13a86d6f` (2026-04-06, "Fixed bug in handling incoming records with invalid length ...", after tag `v0.6`) |
| License | MIT (`bearssl/LICENSE.txt`) |
| Files | `inc/*.h` (public headers, all pulled in by `inner.h`), `src/inner.h`, `src/config.h`, `src/symcipher/aes_ct.c`, `aes_ct_enc.c`, `aes_ct_ctr.c`, `src/hash/ghash_ctmul32.c`, `src/hash/sha2small.c`, `src/ec/ec_c25519_m31.c`, `ec_c25519_m15.c`, `src/codec/{dec,enc}32{be,le}.c`, `src/codec/ccopy.c` |

Reviewers: please diff these files against upstream bearssl.org at the commit above (the mirror
was not cross-checked against bearssl.org from here).

Why BearSSL:
* `aes_ct` is a bitsliced, table-free, constant-time AES (no cache-timing leaks from S-box
  tables, unlike most small AES implementations); `ghash_ctmul32` is GHASH with 32x32->32-bit
  multiplications on masked operands: constant-time if the `MUL` instruction is (true for 32-bit
  result multiplies on Cortex-M3/M4/M33 and common RISC-V cores).
* `ec_c25519_m31` is a constant-time Montgomery ladder for Curve25519 with 30-bit limbs, suited
  to cores with a constant-time 32x32->64 multiplier (Cortex-M4/M7/M33, RISC-V with M). For cores
  whose multiplier is variable-time (Cortex-M0/M0+/M3), build with `-DPQC_X25519_M15`
  (`ec_c25519_m15`, 15-bit limbs, constant-time even with an early-terminating multiplier).
* One small, well-studied, MIT-licensed code base for all classical primitives, written for
  embedded targets, no dynamic allocation, no libc beyond `memcpy` / `memset`.
* `gcm.c` is *not* used: pqchannel-c implements the GCM mode on top of `br_aes_ct_ctr_run` and
  `br_ghash_ctmul32` (`c/src/pqc_port_default.c`), because BearSSL's generic GCM calls the block
  cipher through a function-pointer type that does not match (UB that clang's
  `-fsanitize=function` reports).

Build flags: `-DBR_LE_UNALIGNED=0 -DBR_BE_UNALIGNED=0` (byte-wise encoding instead of unaligned
word access, which is UB in C and flagged by UBSan on x86). Monocypher was the alternative for
X25519 (audited, CC0/BSD-2); it was not chosen to keep a single vendored classical library.
