/*
 * mlkem-native (ML-KEM-768 + ML-KEM-1024 + FIPS 202) as a single compilation unit, portable C
 * backend only: no MLK_CONFIG_USE_NATIVE_BACKEND_* is set, so no assembly / intrinsics are used
 * and it builds for any 32/64-bit target. Shared code (FIPS 202) is compiled once
 * (MLK_CONFIG_MULTILEVEL_WITH_SHARED / _NO_SHARED), internal functions are static.
 *
 * Configuration (all through macros below, the vendored mlkem_native_config.h is unmodified):
 *   MLK_CONFIG_MULTILEVEL_BUILD, MLK_CONFIG_NAMESPACE_PREFIX=pqc_mlk,
 *   MLK_CONFIG_INTERNAL_API_QUALIFIER=static, MLK_CONFIG_NO_RANDOMIZED_API (randomness comes from
 *   the pqchannel RNG callback through enc_derand; no global randombytes() is needed).
 *   PQC_CONFIG_DEVICE_ONLY additionally sets MLK_CONFIG_NO_KEYPAIR_API and MLK_CONFIG_NO_DECAPS_API
 *   (device firmware never needs them) and drops the test helpers below.
 *   MLK_CONFIG_SERIAL_FIPS202_ONLY unless PQC_CONFIG_FIPS202_X4 is defined.
 *   PQC_CONFIG_NO_MLKEM1024 leaves ML-KEM-1024 out.
 *
 * mlkem-native zeroizes its own secret intermediates (mlk_zeroize, inline-asm barrier on GCC/clang).
 * This file is compiled with relaxed warning flags (third-party code).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define MLK_CONFIG_MULTILEVEL_BUILD
#define MLK_CONFIG_NAMESPACE_PREFIX pqc_mlk
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_NO_RANDOMIZED_API
/* one Keccak state at a time when sampling the matrix: ~2 KB less stack and fewer instructions on
 * 32-bit MCUs without SIMD (measured on Cortex-M4); same results. -DPQC_CONFIG_FIPS202_X4 undoes it. */
#ifndef PQC_CONFIG_FIPS202_X4
#define MLK_CONFIG_SERIAL_FIPS202_ONLY
#endif
#ifdef PQC_CONFIG_DEVICE_ONLY
#define MLK_CONFIG_NO_KEYPAIR_API
#define MLK_CONFIG_NO_DECAPS_API
#endif

#ifndef PQC_CONFIG_NO_MLKEM1024
#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_WITH_SHARED
#undef MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#else
#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#endif

#include "pqc_internal.h"

int pqc_mlkem768_enc_derand(uint8_t ct[1088], uint8_t ss[32], const uint8_t pk[1184], const uint8_t coins[32])
{
    return pqc_mlk768_enc_derand(ct, ss, pk, coins) == 0 ? 0 : -1;
}

#ifndef PQC_CONFIG_NO_MLKEM1024
int pqc_mlkem1024_enc_derand(uint8_t ct[1568], uint8_t ss[32], const uint8_t pk[1568], const uint8_t coins[32])
{
    return pqc_mlk1024_enc_derand(ct, ss, pk, coins) == 0 ? 0 : -1;
}
#endif

void pqc_sha3_256(uint8_t out[32], const uint8_t *in, size_t len)
{
    pqc_mlk_sha3_256(out, in, len);
}

#ifndef PQC_CONFIG_DEVICE_ONLY
int pqc_mlkem768_keypair_derand(uint8_t pk[1184], uint8_t sk[2400], const uint8_t seed[64])
{
    return pqc_mlk768_keypair_derand(pk, sk, seed);
}

int pqc_mlkem768_dec(uint8_t ss[32], const uint8_t ct[1088], const uint8_t sk[2400])
{
    return pqc_mlk768_dec(ss, ct, sk);
}

#ifndef PQC_CONFIG_NO_MLKEM1024
int pqc_mlkem1024_keypair_derand(uint8_t pk[1568], uint8_t sk[3168], const uint8_t seed[64])
{
    return pqc_mlk1024_keypair_derand(pk, sk, seed);
}

int pqc_mlkem1024_dec(uint8_t ss[32], const uint8_t ct[1568], const uint8_t sk[3168])
{
    return pqc_mlk1024_dec(ss, ct, sk);
}
#endif

void pqc_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
    pqc_mlk_shake256(out, outlen, in, inlen);
}
#endif
