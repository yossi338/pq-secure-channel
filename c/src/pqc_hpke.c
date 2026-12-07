/*
 * HPKE (RFC 9180) sender: key schedule (mode_base / mode_psk), Export, SetupBaseS / SetupPSKS.
 * KDF is always HKDF-SHA256 (0x0001), the only KDF pqchannel uses.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "pqc_internal.h"

static void suite_id_of(uint8_t sid[10], uint16_t kem_id, uint16_t aead_id)
{
    sid[0] = 'H';
    sid[1] = 'P';
    sid[2] = 'K';
    sid[3] = 'E';
    sid[4] = (uint8_t)(kem_id >> 8);
    sid[5] = (uint8_t)kem_id;
    sid[6] = 0x00;
    sid[7] = 0x01;                       /* HKDF-SHA256 */
    sid[8] = (uint8_t)(aead_id >> 8);
    sid[9] = (uint8_t)aead_id;
}

void pqc_hpke_key_schedule(pqc_hpke_ctx *ctx, uint16_t kem_id, uint16_t aead_id, const uint8_t ss[32],
                           const pqc_slice *info, size_t n_info,
                           const uint8_t *psk, size_t psk_len, const uint8_t *psk_id, size_t psk_id_len)
{
    uint8_t ksc[1 + 32 + 32];   /* key_schedule_context = mode || psk_id_hash || info_hash */
    uint8_t secret[32];
    pqc_slice s;

    memset(ctx, 0, sizeof *ctx);
    suite_id_of(ctx->suite_id, kem_id, aead_id);
    ksc[0] = psk_len ? 0x01 : 0x00;
    s.p = psk_id;
    s.n = psk_id_len;
    pqc_labeled_extract(ksc + 1, NULL, 0, ctx->suite_id, 10, PQC_LABEL("psk_id_hash"), &s, 1);
    pqc_labeled_extract(ksc + 33, NULL, 0, ctx->suite_id, 10, PQC_LABEL("info_hash"), info, n_info);
    s.p = psk;
    s.n = psk_len;
    pqc_labeled_extract(secret, ss, 32, ctx->suite_id, 10, PQC_LABEL("secret"), &s, 1);
    s.p = ksc;
    s.n = sizeof ksc;
    ctx->key_len = aead_id == 0x0001 ? 16 : aead_id == 0x0002 ? 32 : 0;
    if (ctx->key_len) {
        pqc_labeled_expand(ctx->key, ctx->key_len, secret, ctx->suite_id, 10, PQC_LABEL("key"), &s, 1);
        pqc_labeled_expand(ctx->base_nonce, 12, secret, ctx->suite_id, 10, PQC_LABEL("base_nonce"), &s, 1);
    }
    pqc_labeled_expand(ctx->exporter_secret, 32, secret, ctx->suite_id, 10, PQC_LABEL("exp"), &s, 1);
    pqc_wipe(secret, sizeof secret);
    pqc_wipe(ksc, sizeof ksc);
}

void pqc_hpke_export(const pqc_hpke_ctx *ctx, const uint8_t *exp_ctx, size_t exp_ctx_len, uint8_t *out, size_t L)
{
    pqc_slice s;

    s.p = exp_ctx;
    s.n = exp_ctx_len;
    pqc_labeled_expand(out, L, ctx->exporter_secret, ctx->suite_id, 10, PQC_LABEL("sec"), &s, 1);
}

int pqc_hpke_setup_sender(pqc_hpke_ctx *ctx, const pqc_kem_info *kem, const uint8_t *pk, uint8_t *enc,
                          const pqc_slice *info, size_t n_info,
                          const uint8_t *psk, size_t psk_len, const uint8_t *psk_id, size_t psk_id_len,
                          pqc_rng_fn rng, void *rng_ctx)
{
    uint8_t rnd[64];
    uint8_t ss[32];
    int rc;

    if (kem->rand_len > sizeof rnd)
        return PQC_ERR_UNSUPPORTED;
    if (rng(rng_ctx, rnd, kem->rand_len) != 0) {
        rc = PQC_ERR_RNG;
        goto done;
    }
    rc = pqc_kem_encap_derand(kem, enc, ss, pk, rnd);
    if (rc != PQC_OK)
        goto done;
    pqc_hpke_key_schedule(ctx, kem->hpke_id, 0x0002, ss, info, n_info, psk, psk_len, psk_id, psk_id_len);
done:
    pqc_wipe(rnd, sizeof rnd);
    pqc_wipe(ss, sizeof ss);
    return rc;
}
