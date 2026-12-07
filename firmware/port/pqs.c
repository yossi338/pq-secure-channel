/* Device side of pqchannel session v1 (X-Wing). See pqs.h. */
#include "pqs.h"
#include "mbedtls/sha256.h"

#include <string.h>

#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "monocypher.h"
#include "mlkem_native.h" /* MLK_CONFIG_NAMESPACE_PREFIX=mlkem -> mlkem_keypair_derand, ... */

/* SHA3 / SHAKE from mlkem-native's FIPS 202 code (namespace prefix "mlkem_"). */
void mlkem_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);
void mlkem_sha3_256(uint8_t *out, const uint8_t *in, size_t inlen);

#define MLKEM_PK 1184
#define MLKEM_SK 2400
#define MLKEM_CT 1088

static const uint8_t XWING_LABEL[6] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};
static const uint8_t INFO_PREFIX[] = "pqchannel session v1"; /* + the trailing NUL: sizeof() = 21 */
static const uint8_t EXP_UP[] = "pqchannel session up";
static const uint8_t EXP_DOWN[] = "pqchannel session down";
/* "HPKE" || kem 0x647A || kdf 0x0001 || aead 0x0002 */
static const uint8_t SUITE_ID[10] = {'H', 'P', 'K', 'E', 0x64, 0x7a, 0x00, 0x01, 0x00, 0x02};

static void wipe(void *p, size_t n) { crypto_wipe(p, n); }

static void put_u64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}
static uint64_t get_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

/* ------------------------------------------------------------------ X-Wing */
static void xwing_combine(uint8_t ss[32], const uint8_t ss_m[32], const uint8_t ss_x[32], const uint8_t ct_x[32],
                          const uint8_t pk_x[32]) {
    uint8_t buf[32 * 4 + 6];
    memcpy(buf, ss_m, 32); memcpy(buf + 32, ss_x, 32); memcpy(buf + 64, ct_x, 32); memcpy(buf + 96, pk_x, 32);
    memcpy(buf + 128, XWING_LABEL, 6);
    mlkem_sha3_256(ss, buf, sizeof buf);
    wipe(buf, sizeof buf);
}

int xwing_public_key(uint8_t pk[PQS_XWING_PK_LEN], const uint8_t sk[32]) {
    static uint8_t sk_m[MLKEM_SK]; /* static: keeps 2.4 KB off the stack */
    uint8_t e[96];
    mlkem_shake256(e, 96, sk, 32);
    int r = mlkem_keypair_derand(pk, sk_m, e);
    crypto_x25519_public_key(pk + MLKEM_PK, e + 64);
    wipe(e, sizeof e); wipe(sk_m, sizeof sk_m);
    return r ? PQS_ERR_CRYPTO : PQS_OK;
}

int xwing_encaps_derand(uint8_t ct[PQS_XWING_CT_LEN], uint8_t ss[32], const uint8_t pk[PQS_XWING_PK_LEN],
                        const uint8_t eseed[64]) {
    uint8_t ss_m[32], ss_x[32];
    const uint8_t *pk_x = pk + MLKEM_PK;
    if (mlkem_enc_derand(ct, ss_m, pk, eseed) != 0) return PQS_ERR_CRYPTO; /* also checks pk (FIPS 203 7.2) */
    crypto_x25519_public_key(ct + MLKEM_CT, eseed + 32);
    crypto_x25519(ss_x, eseed + 32, pk_x);
    xwing_combine(ss, ss_m, ss_x, ct + MLKEM_CT, pk_x);
    wipe(ss_m, 32); wipe(ss_x, 32);
    return PQS_OK;
}

int xwing_decaps(uint8_t ss[32], const uint8_t ct[PQS_XWING_CT_LEN], const uint8_t sk[32]) {
    static uint8_t pk_m[MLKEM_PK], sk_m[MLKEM_SK];
    uint8_t e[96], ss_m[32], ss_x[32], pk_x[32];
    mlkem_shake256(e, 96, sk, 32);
    int r = mlkem_keypair_derand(pk_m, sk_m, e);
    if (r == 0) r = mlkem_dec(ss_m, ct, sk_m);
    crypto_x25519(ss_x, e + 64, ct + MLKEM_CT);
    crypto_x25519_public_key(pk_x, e + 64);
    xwing_combine(ss, ss_m, ss_x, ct + MLKEM_CT, pk_x);
    wipe(e, 96); wipe(ss_m, 32); wipe(ss_x, 32); wipe(sk_m, sizeof sk_m);
    return r ? PQS_ERR_CRYPTO : PQS_OK;
}

/* ------------------------------------------------------------------ HPKE (RFC 9180) */
typedef struct { const uint8_t *p; size_t n; } span;

/* HMAC-SHA256(key, concat(parts)) */
static int hmac_parts(uint8_t out[32], const uint8_t *key, size_t key_len, const span *parts, int nparts) {
    mbedtls_md_context_t c;
    mbedtls_md_init(&c);
    int r = mbedtls_md_setup(&c, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
    if (!r) r = mbedtls_md_hmac_starts(&c, key, key_len);
    for (int i = 0; !r && i < nparts; i++)
        if (parts[i].n) r = mbedtls_md_hmac_update(&c, parts[i].p, parts[i].n);
    if (!r) r = mbedtls_md_hmac_finish(&c, out);
    mbedtls_md_free(&c);
    return r ? PQS_ERR_CRYPTO : PQS_OK;
}

/* LabeledExtract(salt, label, ikm) = HKDF-Extract(salt, "HPKE-v1" || suite_id || label || ikm) */
static int labeled_extract(uint8_t out[32], const uint8_t *salt, size_t salt_len, const char *label,
                           const uint8_t *ikm, size_t ikm_len) {
    span parts[4] = {{(const uint8_t *)"HPKE-v1", 7}, {SUITE_ID, 10}, {(const uint8_t *)label, strlen(label)},
                     {ikm, ikm_len}};
    return hmac_parts(out, salt, salt_len, parts, 4);
}

/* LabeledExpand(prk, label, info, L) for L <= 32: T(1) = HMAC(prk, I2OSP(L,2) || "HPKE-v1" || suite_id ||
 * label || info || 0x01) */
static int labeled_expand(uint8_t *out, size_t L, const uint8_t prk[32], const char *label, const uint8_t *info,
                          size_t info_len) {
    uint8_t t[32], l2[2] = {(uint8_t)(L >> 8), (uint8_t)L}, one = 1;
    if (L > 32) return PQS_ERR_ARG;
    span parts[6] = {{l2, 2}, {(const uint8_t *)"HPKE-v1", 7}, {SUITE_ID, 10},
                     {(const uint8_t *)label, strlen(label)}, {info, info_len}, {&one, 1}};
    int r = hmac_parts(t, prk, 32, parts, 6);
    memcpy(out, t, L);
    wipe(t, 32);
    return r;
}

int pqs_hpke_exporter_secret(uint8_t exp[32], const uint8_t ss[32], const uint8_t *info, size_t info_len,
                             const uint8_t *psk, size_t psk_len, const uint8_t *psk_id, size_t psk_id_len) {
    uint8_t ctx[65], secret[32];
    int r;
    if ((psk_len == 0) != (psk_id_len == 0)) return PQS_ERR_ARG;
    ctx[0] = psk_len ? 0x01 : 0x00; /* mode_psk : mode_base */
    if ((r = labeled_extract(ctx + 1, NULL, 0, "psk_id_hash", psk_id, psk_id_len))) return r;
    if ((r = labeled_extract(ctx + 33, NULL, 0, "info_hash", info, info_len))) return r;
    if ((r = labeled_extract(secret, ss, 32, "secret", psk, psk_len))) return r;
    r = labeled_expand(exp, 32, secret, "exp", ctx, sizeof ctx);
    wipe(secret, 32);
    return r;
}

int pqs_hpke_export(uint8_t *out, size_t out_len, const uint8_t exp[32], const uint8_t *ctx, size_t ctx_len) {
    return labeled_expand(out, out_len, exp, "sec", ctx, ctx_len);
}

/* ------------------------------------------------------------------ AES-256-GCM helpers */
static void nonce_for(uint8_t n[12], uint64_t ctr) { memset(n, 0, 4); put_u64(n + 4, ctr); }

/* encrypt (dir=1) or decrypt+verify (dir=0); aad = a1 || a2 */
static int gcm(int enc, const uint8_t key[32], uint64_t ctr, const uint8_t *a1, size_t n1, const uint8_t *a2,
               size_t n2, const uint8_t *in, uint8_t *out, size_t len, uint8_t tag[16]) {
    mbedtls_gcm_context g;
    uint8_t nonce[12], t[16];
    size_t olen;
    int r;
    nonce_for(nonce, ctr);
    mbedtls_gcm_init(&g);
    r = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (!r) r = mbedtls_gcm_starts(&g, enc ? MBEDTLS_GCM_ENCRYPT : MBEDTLS_GCM_DECRYPT, nonce, 12);
    if (!r && n1) r = mbedtls_gcm_update_ad(&g, a1, n1);
    if (!r && n2) r = mbedtls_gcm_update_ad(&g, a2, n2);
    if (!r && len) r = mbedtls_gcm_update(&g, in, len, out, len, &olen);
    if (!r) r = mbedtls_gcm_finish(&g, NULL, 0, &olen, t, 16);
    mbedtls_gcm_free(&g);
    if (r) return PQS_ERR_CRYPTO;
    if (enc) { memcpy(tag, t, 16); return PQS_OK; }
    if (crypto_verify16(t, tag) != 0) { if (len) wipe(out, len); return PQS_ERR_AUTH; }
    return PQS_OK;
}

/* ------------------------------------------------------------------ session */
/* hello = 01 | 01 | nonce(8) | kem_scheme | auth | key_id(4) | t(8) | id_len | device_id | enc | tag | [sig] */
#define HELLO_FIXED 25
static const uint8_t EXP_SID[] = "pqchannel session id";

/* key_id = SHA-256(pqchannel public-key header || X-Wing public key)[:4] */
int pqs_key_id(uint8_t kid[4], const uint8_t server_pk[PQS_XWING_PK_LEN]) {
    static const uint8_t hdr[5] = {'P', 'Q', 0x01, 0x01, PQS_SCHEME_XWING};
    uint8_t h[32];
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    int r = mbedtls_sha256_starts(&c, 0);
    if (!r) r = mbedtls_sha256_update(&c, hdr, 5);
    if (!r) r = mbedtls_sha256_update(&c, server_pk, PQS_XWING_PK_LEN);
    if (!r) r = mbedtls_sha256_finish(&c, h);
    mbedtls_sha256_free(&c);
    if (r) return PQS_ERR_CRYPTO;
    memcpy(kid, h, 4);
    return PQS_OK;
}

static int derive_keys(uint8_t k_up[32], uint8_t k_down[32], uint8_t sid[8], const uint8_t ss[32],
                       const uint8_t *prefix, size_t prefix_len, const uint8_t *psk, const uint8_t *psk_id,
                       size_t psk_id_len) {
    uint8_t info[sizeof INFO_PREFIX + HELLO_FIXED + 255], exp[32];
    int r;
    memcpy(info, INFO_PREFIX, sizeof INFO_PREFIX); /* includes the NUL */
    memcpy(info + sizeof INFO_PREFIX, prefix, prefix_len);
    r = pqs_hpke_exporter_secret(exp, ss, info, sizeof INFO_PREFIX + prefix_len, psk, psk ? 32 : 0, psk_id,
                                 psk ? psk_id_len : 0);
    if (!r) r = pqs_hpke_export(k_up, 32, exp, EXP_UP, sizeof EXP_UP - 1);
    if (!r) r = pqs_hpke_export(k_down, 32, exp, EXP_DOWN, sizeof EXP_DOWN - 1);
    if (!r) r = pqs_hpke_export(sid, 8, exp, EXP_SID, sizeof EXP_SID - 1);
    wipe(exp, 32);
    return r;
}

int pqs_connect(pqs_device *d, uint8_t *hello, size_t hello_cap, size_t *hello_len,
                const uint8_t server_pk[PQS_XWING_PK_LEN], const uint8_t *device_id, size_t id_len,
                const uint8_t *psk, uint64_t t, const uint8_t rnd[PQS_RAND_LEN]) {
    size_t prefix_len = HELLO_FIXED + id_len, total = prefix_len + PQS_XWING_CT_LEN + 16;
    uint8_t ss[32];
    int r;
    if (id_len > 255 || (psk && id_len == 0) || hello_cap < total) return PQS_ERR_ARG;
    hello[0] = 0x01; hello[1] = 0x01;
    memcpy(hello + 2, rnd, 8);
    hello[10] = PQS_SCHEME_XWING;
    hello[11] = psk ? 0x01 : 0x00;
    if ((r = pqs_key_id(hello + 12, server_pk))) return r;
    put_u64(hello + 16, t);
    hello[24] = (uint8_t)id_len;
    memcpy(hello + HELLO_FIXED, device_id, id_len);
    if ((r = xwing_encaps_derand(hello + prefix_len, ss, server_pk, rnd + 8))) return r;
    r = derive_keys(d->k_up, d->k_down, d->sid, ss, hello, prefix_len, psk, device_id, id_len);
    wipe(ss, 32);
    if (r) return r;
    /* key-confirmation tag: AES-GCM(k_up, counter 0, aad = prefix || enc, "") */
    if ((r = gcm(1, d->k_up, 0, hello, prefix_len + PQS_XWING_CT_LEN, NULL, 0, NULL, NULL, 0,
                 hello + prefix_len + PQS_XWING_CT_LEN)))
        return r;
    d->next_up = 1;
    d->down_top = 0; d->down_bits = 0; d->down_any = 0;
    *hello_len = total;
    return PQS_OK;
}

int pqs_msg_seal_raw(const uint8_t key[32], uint8_t type, const uint8_t sid[8], uint64_t ctr, uint8_t *out,
                     const uint8_t *pt, size_t pt_len, const uint8_t *aad, size_t aad_len) {
    out[0] = 0x01; out[1] = type;
    memcpy(out + 2, sid, 8);
    put_u64(out + 10, ctr);
    return gcm(1, key, ctr, out, 18, aad, aad_len, pt, out + 18, pt_len, out + 18 + pt_len);
}

int pqs_msg_open_raw(const uint8_t key[32], uint8_t type, const uint8_t sid[8], uint8_t *pt, const uint8_t *msg,
                     size_t msg_len, const uint8_t *aad, size_t aad_len) {
    if (msg_len < PQS_OVERHEAD || msg[0] != 0x01 || msg[1] != type || memcmp(msg + 2, sid, 8) != 0)
        return PQS_ERR_FORMAT;
    size_t n = msg_len - PQS_OVERHEAD;
    uint8_t tag[16];
    memcpy(tag, msg + 18 + n, 16);
    return gcm(0, key, get_u64(msg + 10), msg, 18, aad, aad_len, msg + 18, pt, n, tag);
}

#define MAX_COUNTER ((((uint64_t)1) << 48) - 1)

int pqs_seal(pqs_device *d, uint8_t *out, size_t out_cap, size_t *out_len, const uint8_t *pt, size_t pt_len,
             const uint8_t *aad, size_t aad_len) {
    if (out_cap < pt_len + PQS_OVERHEAD) return PQS_ERR_ARG;
    if (d->next_up > MAX_COUNTER) return PQS_ERR_ARG; /* renew the session */
    int r = pqs_msg_seal_raw(d->k_up, 0x02, d->sid, d->next_up, out, pt, pt_len, aad, aad_len);
    if (r) return r;
    d->next_up++;
    *out_len = pt_len + PQS_OVERHEAD;
    return PQS_OK;
}

static int window_ok(const pqs_device *d, uint64_t n) {
    if (!d->down_any || n > d->down_top) return 1;
    uint64_t back = d->down_top - n;
    return back < 64 && !((d->down_bits >> back) & 1);
}

int pqs_open(pqs_device *d, uint8_t *pt, size_t pt_cap, size_t *pt_len, const uint8_t *msg, size_t msg_len,
             const uint8_t *aad, size_t aad_len) {
    if (msg_len < PQS_OVERHEAD || pt_cap < msg_len - PQS_OVERHEAD) return PQS_ERR_ARG;
    uint64_t n = get_u64(msg + 10);
    if (n > MAX_COUNTER) return PQS_ERR_FORMAT;
    if (!window_ok(d, n)) return PQS_ERR_REPLAY;
    int r = pqs_msg_open_raw(d->k_down, 0x03, d->sid, pt, msg, msg_len, aad, aad_len);
    if (r) return r;
    if (!d->down_any || n > d->down_top) {
        uint64_t shift = d->down_any ? n - d->down_top : 64;
        d->down_bits = shift < 64 ? (d->down_bits << shift) | 1 : 1;
        d->down_top = n;
        d->down_any = 1;
    } else {
        d->down_bits |= (uint64_t)1 << (d->down_top - n);
    }
    *pt_len = msg_len - PQS_OVERHEAD;
    return PQS_OK;
}

int pqs_test_server_accept(const uint8_t *hello, size_t hello_len, const uint8_t server_sk[32],
                           const uint8_t *psk, uint8_t k_up[32], uint8_t k_down[32], uint8_t sid[8]) {
    uint8_t ss[32];
    if (hello_len < HELLO_FIXED || hello[0] != 1 || hello[1] != 1 || hello[10] != PQS_SCHEME_XWING)
        return PQS_ERR_FORMAT;
    size_t id_len = hello[24], prefix_len = HELLO_FIXED + id_len;
    if (hello_len < prefix_len + PQS_XWING_CT_LEN + 16) return PQS_ERR_FORMAT;
    if ((hello[11] == 1) != (psk != NULL)) return PQS_ERR_AUTH;
    int r = xwing_decaps(ss, hello + prefix_len, server_sk);
    if (!r) r = derive_keys(k_up, k_down, sid, ss, hello, prefix_len, psk, hello + HELLO_FIXED, id_len);
    wipe(ss, 32);
    if (r) return r;
    uint8_t tag[16];
    memcpy(tag, hello + prefix_len + PQS_XWING_CT_LEN, 16);
    return gcm(0, k_up, 0, hello, prefix_len + PQS_XWING_CT_LEN, NULL, 0, NULL, NULL, 0, tag);
}
