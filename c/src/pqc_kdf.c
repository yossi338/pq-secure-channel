/*
 * HMAC-SHA256 (RFC 2104) and the HPKE labeled HKDF functions (RFC 9180 section 4, RFC 5869).
 * Streaming: concatenated inputs are fed piece by piece, nothing is copied into large buffers.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "pqc_internal.h"

static const uint8_t HPKE_V1[7] = { 'H', 'P', 'K', 'E', '-', 'v', '1' };

void pqc_hmac_init(pqc_hmac_ctx *h, const uint8_t *key, size_t key_len)
{
    uint8_t ipad[64];
    size_t i;

    /* all keys used here are <= 32 bytes; longer keys would have to be hashed first */
    memset(ipad, 0, sizeof ipad);
    if (key_len > 64)
        key_len = 64;
    if (key_len)
        memcpy(ipad, key, key_len);
    for (i = 0; i < 64; i++) {
        h->opad_key[i] = (uint8_t)(ipad[i] ^ 0x5c);
        ipad[i] ^= 0x36;
    }
    pqc_port_sha256_init(&h->inner);
    pqc_port_sha256_update(&h->inner, ipad, 64);
    pqc_wipe(ipad, sizeof ipad);
}

void pqc_hmac_update(pqc_hmac_ctx *h, const uint8_t *data, size_t len)
{
    if (len)
        pqc_port_sha256_update(&h->inner, data, len);
}

void pqc_hmac_final(pqc_hmac_ctx *h, uint8_t out[32])
{
    uint8_t ihash[32];

    pqc_port_sha256_final(&h->inner, ihash);
    pqc_port_sha256_init(&h->inner);
    pqc_port_sha256_update(&h->inner, h->opad_key, 64);
    pqc_port_sha256_update(&h->inner, ihash, 32);
    pqc_port_sha256_final(&h->inner, out);
    pqc_wipe(ihash, sizeof ihash);
    pqc_wipe(h, sizeof *h);
}

void pqc_labeled_extract(uint8_t out[32], const uint8_t *salt, size_t salt_len,
                         const uint8_t *suite_id, size_t suite_id_len, const uint8_t *label, size_t label_len,
                         const pqc_slice *ikm, size_t n_ikm)
{
    pqc_hmac_ctx h;
    size_t i;

    /* HKDF-Extract: an empty salt is HashLen zero bytes, which HMAC pads to the same key */
    pqc_hmac_init(&h, salt, salt_len);
    pqc_hmac_update(&h, HPKE_V1, sizeof HPKE_V1);
    pqc_hmac_update(&h, suite_id, suite_id_len);
    pqc_hmac_update(&h, label, label_len);
    for (i = 0; i < n_ikm; i++)
        pqc_hmac_update(&h, ikm[i].p, ikm[i].n);
    pqc_hmac_final(&h, out);
}

void pqc_labeled_expand(uint8_t *out, size_t L, const uint8_t prk[32],
                        const uint8_t *suite_id, size_t suite_id_len, const uint8_t *label, size_t label_len,
                        const pqc_slice *info, size_t n_info)
{
    pqc_hmac_ctx h;
    uint8_t t[32];
    uint8_t len2[2];
    const uint8_t one = 0x01;
    size_t i;

    /* L <= HashLen: HKDF-Expand is the single block T(1) = HMAC(prk, info || 0x01) */
    if (L > 32)
        L = 32;
    len2[0] = (uint8_t)(L >> 8);
    len2[1] = (uint8_t)L;
    pqc_hmac_init(&h, prk, 32);
    pqc_hmac_update(&h, len2, 2);
    pqc_hmac_update(&h, HPKE_V1, sizeof HPKE_V1);
    pqc_hmac_update(&h, suite_id, suite_id_len);
    pqc_hmac_update(&h, label, label_len);
    for (i = 0; i < n_info; i++)
        pqc_hmac_update(&h, info[i].p, info[i].n);
    pqc_hmac_update(&h, &one, 1);
    pqc_hmac_final(&h, t);
    memcpy(out, t, L);
    pqc_wipe(t, sizeof t);
}
