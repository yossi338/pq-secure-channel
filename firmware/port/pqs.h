/*
 * pqs: device side of "pqchannel session v1" (docs/PROTOCOL_SESSION.md in pq-secure-channel),
 * X-Wing (ML-KEM-768 + X25519) only, HPKE (RFC 9180) mode_base / mode_psk, HKDF-SHA256,
 * AES-256-GCM. Reference port used by the emulator harness in firmware/ of pq-secure-channel.
 *
 * Libraries: mlkem-native v2.1.0 (ML-KEM-768, SHA3/SHAKE), Monocypher 4.0.2 (X25519),
 * mbedTLS 3.6.2 (SHA-256/HMAC, AES-GCM). No heap use.
 */
#ifndef PQS_H
#define PQS_H
#include <stddef.h>
#include <stdint.h>

#define PQS_XWING_PK_LEN 1216
#define PQS_XWING_CT_LEN 1120
#define PQS_XWING_SK_LEN 32
#define PQS_SCHEME_XWING 0x14
#define PQS_OVERHEAD 34 /* header 18 + tag 16 */
#define PQS_RAND_LEN 72 /* hello nonce 8 + X-Wing eseed 64 */

enum { PQS_OK = 0, PQS_ERR_ARG = -1, PQS_ERR_CRYPTO = -2, PQS_ERR_AUTH = -3, PQS_ERR_REPLAY = -4,
       PQS_ERR_FORMAT = -5 };

typedef struct {
    uint8_t sid[8];
    uint8_t k_up[32], k_down[32];
    uint64_t next_up;    /* next counter to send (starts at 1; 0 = hello tag) */
    uint64_t down_top;   /* highest down counter accepted */
    uint64_t down_bits;  /* bit i = down_top - i was accepted */
    int down_any;
} pqs_device;

/* ---- X-Wing (draft-connolly-cfrg-xwing-kem) ---- */
int xwing_public_key(uint8_t pk[PQS_XWING_PK_LEN], const uint8_t sk[32]);
int xwing_encaps_derand(uint8_t ct[PQS_XWING_CT_LEN], uint8_t ss[32], const uint8_t pk[PQS_XWING_PK_LEN],
                        const uint8_t eseed[64]);
int xwing_decaps(uint8_t ss[32], const uint8_t ct[PQS_XWING_CT_LEN], const uint8_t sk[32]);

/* ---- HPKE key schedule for suite (X-Wing, HKDF-SHA256, AES-256-GCM), exporter only ---- */
int pqs_hpke_exporter_secret(uint8_t exp[32], const uint8_t ss[32], const uint8_t *info, size_t info_len,
                             const uint8_t *psk, size_t psk_len, const uint8_t *psk_id, size_t psk_id_len);
int pqs_hpke_export(uint8_t *out, size_t out_len, const uint8_t exp[32], const uint8_t *ctx, size_t ctx_len);

/* ---- session (device side) ----
 * rnd: 72 bytes from the device TRNG (8 session id || 64 X-Wing eseed).
 * psk: 32 bytes or NULL (then auth = none). t: Unix seconds or 0. */
int pqs_connect(pqs_device *d, uint8_t *hello, size_t hello_cap, size_t *hello_len,
                const uint8_t server_pk[PQS_XWING_PK_LEN], const uint8_t *device_id, size_t id_len,
                const uint8_t *psk, uint64_t t, const uint8_t rnd[PQS_RAND_LEN]);
int pqs_seal(pqs_device *d, uint8_t *out, size_t out_cap, size_t *out_len, const uint8_t *pt, size_t pt_len,
             const uint8_t *aad, size_t aad_len);
int pqs_open(pqs_device *d, uint8_t *pt, size_t pt_cap, size_t *pt_len, const uint8_t *msg, size_t msg_len,
             const uint8_t *aad, size_t aad_len);

/* Raw message crypto with an explicit key/type/counter (used by the KAT harness for byte-exact checks). */
int pqs_msg_seal_raw(const uint8_t key[32], uint8_t type, const uint8_t sid[8], uint64_t ctr, uint8_t *out,
                     const uint8_t *pt, size_t pt_len, const uint8_t *aad, size_t aad_len);
int pqs_msg_open_raw(const uint8_t key[32], uint8_t type, const uint8_t sid[8], uint8_t *pt, const uint8_t *msg,
                     size_t msg_len, const uint8_t *aad, size_t aad_len);

/* TEST ONLY (server role, needs the server private key): re-derive k_up/k_down from a hello and check
 * its tag. Lets the emulator check the KAT vectors end to end. psk may be NULL. */
int pqs_test_server_accept(const uint8_t *hello, size_t hello_len, const uint8_t server_sk[32],
                           const uint8_t *psk, uint8_t k_up[32], uint8_t k_down[32], uint8_t sid[8]);

/* key_id(4) of a server public key, as carried in the hello (SHA-256(header || pk)[:4]). */
int pqs_key_id(uint8_t kid[4], const uint8_t server_pk[PQS_XWING_PK_LEN]);
#endif
