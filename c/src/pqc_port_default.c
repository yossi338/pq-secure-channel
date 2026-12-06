/*
 * Default platform primitives on top of vendored BearSSL (MIT):
 *   SHA-256      sha2small.c
 *   AES-GCM      aes_ct (bitsliced, constant-time, no tables) + ghash_ctmul32 (constant-time
 *                carry-less multiply on 32-bit words); the GCM mode itself is below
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
/*
 * AES-GCM (NIST SP 800-38D, 96-bit IV) from BearSSL's constant-time AES-CTR (aes_ct) and GHASH
 * (ghash_ctmul32), called directly. BearSSL's generic gcm.c is not used: it calls the block
 * cipher through a vtable whose function-pointer types do not match the implementation, which
 * clang's -fsanitize=function reports as undefined behaviour.
 */
typedef struct {
    uint8_t y[16];      /* GHASH accumulator */
    uint8_t h[16];      /* hash key */
    uint8_t buf[16];    /* partial block */
    size_t fill;
} gcm_ghash;

static void ghash_feed(gcm_ghash *g, const uint8_t *p, size_t n)
{
    size_t take, full;

    if (g->fill) {
        take = 16 - g->fill < n ? 16 - g->fill : n;
        memcpy(g->buf + g->fill, p, take);
        g->fill += take;
        p += take;
        n -= take;
        if (g->fill < 16)
            return;
        br_ghash_ctmul32(g->y, g->h, g->buf, 16);
        g->fill = 0;
    }
    full = n & ~(size_t)15;
    if (full)
        br_ghash_ctmul32(g->y, g->h, p, full);
    if (n - full) {
        memcpy(g->buf, p + full, n - full);
        g->fill = n - full;
    }
}

static void ghash_pad(gcm_ghash *g)
{
    if (g->fill) {
        memset(g->buf + g->fill, 0, 16 - g->fill);
        br_ghash_ctmul32(g->y, g->h, g->buf, 16);
        g->fill = 0;
    }
}

static void put_be64(uint8_t *p, uint64_t v)
{
    int i;

    for (i = 7; i >= 0; i--) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

int pqc_port_aes_gcm(int encrypt, const uint8_t *key, size_t key_len, const uint8_t nonce[12],
                     const uint8_t *aad1, size_t aad1_len, const uint8_t *aad2, size_t aad2_len,
                     uint8_t *buf, size_t len, uint8_t tag[16])
{
    br_aes_ct_ctr_keys aes;
    gcm_ghash g;
    uint8_t ej0[16], lens[16];
    uint32_t diff = 0;
    size_t i;
    int rc = 0;

    br_aes_ct_ctr_init(&aes, key, key_len);
    memset(&g, 0, sizeof g);
    br_aes_ct_ctr_run(&aes, g.y, 0, g.h, 16);        /* H = E_K(0^128) (g.y is 12 zero bytes here) */
    memset(ej0, 0, sizeof ej0);
    br_aes_ct_ctr_run(&aes, nonce, 1, ej0, 16);      /* E_K(J0), J0 = IV || 0^31 || 1 */

    if (aad1_len)
        ghash_feed(&g, aad1, aad1_len);
    if (aad2_len)
        ghash_feed(&g, aad2, aad2_len);
    ghash_pad(&g);
    if (encrypt && len)
        br_aes_ct_ctr_run(&aes, nonce, 2, buf, len);
    if (len) {
        ghash_feed(&g, buf, len);                    /* GHASH over the ciphertext */
        ghash_pad(&g);
    }
    if (!encrypt && len)
        br_aes_ct_ctr_run(&aes, nonce, 2, buf, len);
    put_be64(lens, ((uint64_t)aad1_len + (uint64_t)aad2_len) << 3);
    put_be64(lens + 8, (uint64_t)len << 3);
    br_ghash_ctmul32(g.y, g.h, lens, 16);
    for (i = 0; i < 16; i++)
        g.y[i] ^= ej0[i];
    if (encrypt) {
        memcpy(tag, g.y, 16);
    } else {
        for (i = 0; i < 16; i++)
            diff |= (uint32_t)(g.y[i] ^ tag[i]);
        rc = -(int)((diff | (0u - diff)) >> 31);   /* 0 if equal, -1 otherwise; no branch on data */
    }
    pqc_wipe(&aes, sizeof aes);
    pqc_wipe(&g, sizeof g);
    pqc_wipe(ej0, sizeof ej0);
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
