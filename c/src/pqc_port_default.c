/*
 * Default platform primitives on top of vendored BearSSL (MIT):
 *   SHA-256      sha2small.c
 *   AES-GCM      aes_ct (bitsliced, constant-time, no tables) + ghash_ctmul32 (constant-time
 *                carry-less multiply on 32-bit words) + gcm.c
 *   X25519       ec_c25519_m31 (default) or ec_c25519_m15 (-DPQC_X25519_M15, for cores whose
 *                32x32->64 multiply is not constant time, e.g. Cortex-M3)
 * Each block can be replaced by a hardware implementation, see include/pqchannel_port.h.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "pqc_internal.h"
#include "bearssl.h"

#ifndef PQC_PORT_CUSTOM_SHA256
typedef char pqc_sha256_ctx_fits[(sizeof(br_sha256_context) <= sizeof(pqc_sha256_ctx)) ? 1 : -1];

void pqc_port_sha256_init(pqc_sha256_ctx *ctx)
{
    br_sha256_init((br_sha256_context *)(void *)ctx);
}

void pqc_port_sha256_update(pqc_sha256_ctx *ctx, const uint8_t *data, size_t len)
{
    br_sha256_update((br_sha256_context *)(void *)ctx, data, len);
}

void pqc_port_sha256_final(pqc_sha256_ctx *ctx, uint8_t out[32])
{
    br_sha256_out((const br_sha256_context *)(void *)ctx, out);
}
#endif

#ifndef PQC_PORT_CUSTOM_AESGCM
int pqc_port_aes_gcm(int encrypt, const uint8_t *key, size_t key_len, const uint8_t nonce[12],
                     const uint8_t *aad1, size_t aad1_len, const uint8_t *aad2, size_t aad2_len,
                     uint8_t *buf, size_t len, uint8_t tag[16])
{
    br_aes_ct_ctr_keys aes;
    br_gcm_context gcm;
    int rc = 0;

    br_aes_ct_ctr_init(&aes, key, key_len);
    br_gcm_init(&gcm, &aes.vtable, br_ghash_ctmul32);
    br_gcm_reset(&gcm, nonce, 12);
    if (aad1_len)
        br_gcm_aad_inject(&gcm, aad1, aad1_len);
    if (aad2_len)
        br_gcm_aad_inject(&gcm, aad2, aad2_len);
    br_gcm_flip(&gcm);
    if (len)
        br_gcm_run(&gcm, encrypt ? 1 : 0, buf, len);
    if (encrypt)
        br_gcm_get_tag(&gcm, tag);
    else
        rc = br_gcm_check_tag(&gcm, tag) ? 0 : -1;
    pqc_wipe(&aes, sizeof aes);
    pqc_wipe(&gcm, sizeof gcm);
    return rc;
}
#endif

#ifndef PQC_PORT_CUSTOM_X25519
int pqc_port_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32])
{
#ifdef PQC_X25519_M15
    const br_ec_impl *impl = &br_ec_c25519_m15;
#else
    const br_ec_impl *impl = &br_ec_c25519_m31;
#endif
    uint8_t k[32];
    size_t i;

    /* BearSSL takes the Curve25519 multiplier big-endian; RFC 7748 scalars are little-endian. */
    for (i = 0; i < 32; i++)
        k[i] = scalar[31 - i];
    memcpy(out, point, 32);
    impl->mul(out, 32, k, 32, BR_EC_curve25519);
    pqc_wipe(k, sizeof k);
    return 0;
}
#endif
