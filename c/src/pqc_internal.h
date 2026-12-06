/*
 * Internal interfaces of pqchannel-c. Not part of the public API; symbols are exported only so the
 * known-answer tests can reach them.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef PQC_INTERNAL_H
#define PQC_INTERNAL_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pqchannel.h"
#include "pqchannel_port.h"

/* ---- utilities (pqc_util.c) ---------------------------------------------------------------- */
void pqc_wipe(void *p, size_t n);                 /* zeroize; not optimised away */
void pqc_burn_stack(size_t n);                    /* zeroize ~n bytes of stack below the caller */
uint32_t pqc_ct_is_zero(const uint8_t *p, size_t n); /* 1 if all zero, constant time */

#ifndef PQC_CONFIG_BURN_STACK
#define PQC_CONFIG_BURN_STACK 1   /* scrub vendored code's stack temporaries after each call */
#endif
/* bytes scrubbed below the API function's frame (cover the measured depth of the vendored code) */
#ifndef PQC_BURN_CONNECT
#define PQC_BURN_CONNECT 2048
#endif
#ifndef PQC_BURN_MESSAGE
#define PQC_BURN_MESSAGE 2048
#endif
#ifndef PQC_BURN_X25519
#define PQC_BURN_X25519 1536
#endif

/* A (pointer, length) slice; used to feed concatenations without copying. */
typedef struct {
    const uint8_t *p;
    size_t n;
} pqc_slice;

/* ---- HMAC / HPKE labeled KDF (pqc_kdf.c) ----------------------------------------------------- */
typedef struct {
    pqc_sha256_ctx inner;
    uint8_t opad_key[64];
} pqc_hmac_ctx;

void pqc_hmac_init(pqc_hmac_ctx *h, const uint8_t *key, size_t key_len); /* key_len <= 64 */
void pqc_hmac_update(pqc_hmac_ctx *h, const uint8_t *data, size_t len);
void pqc_hmac_final(pqc_hmac_ctx *h, uint8_t out[32]);                   /* wipes h */

/* Label literal -> (pointer, length) arguments, without strlen. */
#define PQC_LABEL(s) ((const uint8_t *)(s)), (sizeof(s) - 1)

/* LabeledExtract(salt, label, ikm = ikm[0] || ... ) (RFC 9180 4). salt may be empty. */
void pqc_labeled_extract(uint8_t out[32], const uint8_t *salt, size_t salt_len,
                         const uint8_t *suite_id, size_t suite_id_len, const uint8_t *label, size_t label_len,
                         const pqc_slice *ikm, size_t n_ikm);
/* LabeledExpand(prk, label, info = info[0] || ..., L), L <= 32. */
void pqc_labeled_expand(uint8_t *out, size_t L, const uint8_t prk[32],
                        const uint8_t *suite_id, size_t suite_id_len, const uint8_t *label, size_t label_len,
                        const pqc_slice *info, size_t n_info);

/* ---- KEMs (pqc_kem.c) ------------------------------------------------------------------------ */
typedef struct {
    uint8_t scheme;        /* PQC_KEM_* */
    uint16_t hpke_id;      /* HPKE KEM id */
    size_t pk_len;         /* raw public key length (without the 5-byte header) */
    size_t enc_len;
    size_t rand_len;       /* random bytes consumed by encap */
} pqc_kem_info;

const pqc_kem_info *pqc_kem_lookup(uint8_t scheme);   /* NULL if unsupported */

/* Encapsulate with explicit randomness (rand_len bytes). Returns PQC_OK or PQC_ERR_KEY. */
int pqc_kem_encap_derand(const pqc_kem_info *kem, uint8_t *enc, uint8_t ss[32],
                         const uint8_t *pk, const uint8_t *rand);

/* DHKEM(X25519) DeriveKeyPair (RFC 9180 7.1.3). */
void pqc_dhkem_x25519_derive_keypair(uint8_t sk[32], uint8_t pk[32], const uint8_t ikm[32]);

/* ML-KEM / FIPS 202 glue (pqc_mlkem.c, compiled with mlkem-native in the same unit). */
int pqc_mlkem768_enc_derand(uint8_t ct[1088], uint8_t ss[32], const uint8_t pk[1184], const uint8_t coins[32]);
int pqc_mlkem1024_enc_derand(uint8_t ct[1568], uint8_t ss[32], const uint8_t pk[1568], const uint8_t coins[32]);
void pqc_sha3_256(uint8_t out[32], const uint8_t *in, size_t len);
/* test-only helpers (server side), used by the KAT programs */
int pqc_mlkem768_keypair_derand(uint8_t pk[1184], uint8_t sk[2400], const uint8_t seed[64]);
int pqc_mlkem768_dec(uint8_t ss[32], const uint8_t ct[1088], const uint8_t sk[2400]);
int pqc_mlkem1024_keypair_derand(uint8_t pk[1568], uint8_t sk[3168], const uint8_t seed[64]);
int pqc_mlkem1024_dec(uint8_t ss[32], const uint8_t ct[1568], const uint8_t sk[3168]);
void pqc_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

/* ---- HPKE (pqc_hpke.c): sender side, KDF = HKDF-SHA256 --------------------------------------- */
typedef struct {
    uint8_t suite_id[10];
    uint8_t key[32];
    size_t key_len;        /* Nk: 16, 32, or 0 for export-only */
    uint8_t base_nonce[12];
    uint8_t exporter_secret[32];
} pqc_hpke_ctx;

/* RFC 9180 KeySchedule. aead_id: 1 (AES-128-GCM), 2 (AES-256-GCM) or 0xFFFF (export-only).
 * psk/psk_id: both empty (mode_base) or both set (mode_psk). */
void pqc_hpke_key_schedule(pqc_hpke_ctx *ctx, uint16_t kem_id, uint16_t aead_id, const uint8_t ss[32],
                           const pqc_slice *info, size_t n_info,
                           const uint8_t *psk, size_t psk_len, const uint8_t *psk_id, size_t psk_id_len);
void pqc_hpke_export(const pqc_hpke_ctx *ctx, const uint8_t *exp_ctx, size_t exp_ctx_len,
                     uint8_t *out, size_t L);      /* L <= 32 */
/* SetupBaseS / SetupPSKS with the suite (kem, HKDF-SHA256, AES-256-GCM) */
int pqc_hpke_setup_sender(pqc_hpke_ctx *ctx, const pqc_kem_info *kem, const uint8_t *pk, uint8_t *enc,
                          const pqc_slice *info, size_t n_info,
                          const uint8_t *psk, size_t psk_len, const uint8_t *psk_id, size_t psk_id_len,
                          pqc_rng_fn rng, void *rng_ctx);

/* ---- session (pqc_session.c) ----------------------------------------------------------------- */
/* Test hook: set up a session from known keys (as after connect). */
void pqc_session_init_keys(pqc_session *s, const uint8_t session_id[8], const uint8_t k_up[32],
                           const uint8_t k_down[32]);

#endif /* PQC_INTERNAL_H */
