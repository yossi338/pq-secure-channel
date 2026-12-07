/*
 * pqchannel session v1, device side (docs/PROTOCOL_SESSION.md, src/pqchannel/session.py).
 *
 * hello   = 0x01 | 0x01 | nonce(8) | kem_scheme(1) | auth(1) | key_id(4) | t(8) | id_len(1) | device_id | enc | tag(16)
 *           key_id = SHA-256(server_pk)[:4]; session_id = HPKE Export("pqchannel session id", 8)
 * message = 0x01 | type(1) | session_id(8) | counter(8) | AES-256-GCM(k_dir, 0^4 || counter, header || aad, payload)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "pqc_internal.h"

#define VERSION      0x01
#define T_HELLO      0x01
#define T_UP         0x02
#define T_DOWN       0x03
#define AUTH_NONE    0x00
#define AUTH_PSK     0x01
#define WINDOW       64
#define MAX_COUNTER  ((((uint64_t)1) << 48) - 1)
#define SESSION_MAGIC 0x50514331u   /* "PQC1" */
/* largest payload AES-GCM allows with a 32-bit block counter: 2^36 - 32 bytes */
#define GCM_MAX_LEN  ((((uint64_t)1) << 36) - 32)

static const uint8_t INFO[] = "pqchannel session v1";           /* + its terminating NUL */
static const uint8_t EXP_UP[] = "pqchannel session up";
static const uint8_t EXP_DOWN[] = "pqchannel session down";
static const uint8_t EXP_SID[] = "pqchannel session id";

static void put_u64(uint8_t *p, uint64_t v)
{
    int i;

    for (i = 7; i >= 0; i--) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

static uint64_t get_u64(const uint8_t *p)
{
    uint64_t v = 0;
    int i;

    for (i = 0; i < 8; i++)
        v = (v << 8) | p[i];
    return v;
}

static void nonce_of(uint8_t nonce[12], uint64_t counter)
{
    memset(nonce, 0, 4);
    put_u64(nonce + 4, counter);
}

/* overlap-safe byte move (no memmove dependency) */
static void move_bytes(uint8_t *dst, const uint8_t *src, size_t n)
{
    size_t i;

    if (dst == src || n == 0)
        return;
    /* compare addresses as integers: relational comparison of unrelated pointers is undefined in C */
    if ((uintptr_t)dst < (uintptr_t)src) {
        for (i = 0; i < n; i++)
            dst[i] = src[i];
    } else {
        for (i = n; i > 0; i--)
            dst[i - 1] = src[i - 1];
    }
}

/* session ids are public: a plain comparison is fine */
static int bytes_differ(const uint8_t *a, const uint8_t *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
        if (a[i] != b[i])
            return 1;
    return 0;
}

static int parse_server_key(const uint8_t *pk, size_t pk_len, const pqc_kem_info **kem)
{
    uint8_t scheme;

    if (pk == NULL || pk_len < PQC_KEY_HEADER_LEN || pk[0] != 'P' || pk[1] != 'Q' || pk[2] != 0x01
        || pk[3] != 0x01 /* KIND_KEM_PUBLIC */)
        return PQC_ERR_KEY;
    scheme = pk[4];
    *kem = pqc_kem_lookup(scheme);
    if (*kem == NULL) {
        /* other pqchannel KEM schemes: 0x15 MLKEM1024-P384 and the read-only v0.2 legacy ones */
        return (scheme == 0x15 || scheme == 0x01 || scheme == 0x12 || scheme == 0x13 || scheme == 0x03
                || scheme == 0x04) ? PQC_ERR_UNSUPPORTED : PQC_ERR_KEY;
    }
    if (pk_len != PQC_KEY_HEADER_LEN + (*kem)->pk_len)
        return PQC_ERR_KEY;
    return PQC_OK;
}

int pqc_server_key_info(const uint8_t *server_pk, size_t server_pk_len, uint8_t *scheme, size_t *enc_len)
{
    const pqc_kem_info *kem = NULL;
    int rc = parse_server_key(server_pk, server_pk_len, &kem);

    if (rc != PQC_OK)
        return rc;
    if (scheme)
        *scheme = kem->scheme;
    if (enc_len)
        *enc_len = kem->enc_len;
    return PQC_OK;
}

size_t pqc_hello_len(const uint8_t *server_pk, size_t server_pk_len, size_t device_id_len)
{
    size_t enc_len;

    if (device_id_len > PQC_DEVICE_ID_MAX_LEN
        || pqc_server_key_info(server_pk, server_pk_len, NULL, &enc_len) != PQC_OK)
        return 0;
    return PQC_HELLO_LEN(enc_len, device_id_len);
}

void pqc_session_wipe(pqc_session *s)
{
    pqc_wipe(s, sizeof *s);
}

const uint8_t *pqc_session_id(const pqc_session *s)
{
    return (s != NULL && s->priv_magic == SESSION_MAGIC) ? s->priv_session_id : NULL;
}

size_t pqc_session_size(void)
{
    return sizeof(pqc_session);
}

void pqc_session_init_keys(pqc_session *s, const uint8_t session_id[8], const uint8_t k_up[32],
                           const uint8_t k_down[32])
{
    pqc_session_wipe(s);
    memcpy(s->priv_session_id, session_id, 8);
    memcpy(s->priv_k_up, k_up, 32);
    memcpy(s->priv_k_down, k_down, 32);
    s->priv_next_up = 1;          /* counter 0 of the up direction is the hello tag */
    s->priv_win_top = 0;
    s->priv_win_bits = 0;
    s->priv_magic = SESSION_MAGIC;
}

int pqc_session_connect(pqc_session *s,
                        const uint8_t *server_pk, size_t server_pk_len,
                        const uint8_t *device_id, size_t device_id_len,
                        const uint8_t *psk, size_t psk_len,
                        uint64_t timestamp,
                        pqc_rng_fn rng, void *rng_ctx,
                        uint8_t *hello, size_t hello_cap, size_t *hello_len)
{
    const pqc_kem_info *kem = NULL;
    pqc_hpke_ctx hpke;
    pqc_slice info[2];
    uint8_t hello_nonce[8], sid[8], k_up[32], k_down[32], nonce[12];
    pqc_sha256_ctx sha;
    uint8_t digest[32];
    size_t prefix_len, need;
    int rc;

    if (s == NULL)
        return PQC_ERR_ARG;
    pqc_session_wipe(s);
    if (hello_len == NULL || hello == NULL || rng == NULL || device_id_len > PQC_DEVICE_ID_MAX_LEN
        || (device_id_len != 0 && device_id == NULL) || (timestamp >> 63) != 0)
        return PQC_ERR_ARG;
    *hello_len = 0;
    if (psk != NULL && (psk_len < PQC_PSK_MIN_LEN || device_id_len == 0))
        return PQC_ERR_ARG;
    if (psk == NULL && psk_len != 0)
        return PQC_ERR_ARG;
    rc = parse_server_key(server_pk, server_pk_len, &kem);
    if (rc != PQC_OK)
        return rc;
    prefix_len = PQC_HELLO_FIXED_LEN + device_id_len;
    need = PQC_HELLO_LEN(kem->enc_len, device_id_len);
    if (hello_cap < need) {
        *hello_len = need;
        return PQC_ERR_BUFFER;
    }

    if (rng(rng_ctx, hello_nonce, sizeof hello_nonce) != 0) {
        rc = PQC_ERR_RNG;
        goto fail;
    }
    hello[0] = VERSION;
    hello[1] = T_HELLO;
    memcpy(hello + 2, hello_nonce, 8);
    hello[10] = kem->scheme;
    hello[11] = psk != NULL ? AUTH_PSK : AUTH_NONE;
    /* key_id = SHA-256(server public key incl. its 5-byte header)[:4] (public value) */
    pqc_port_sha256_init(&sha);
    pqc_port_sha256_update(&sha, server_pk, server_pk_len);
    pqc_port_sha256_final(&sha, digest);
    memcpy(hello + 12, digest, PQC_KEY_ID_LEN);
    put_u64(hello + 16, timestamp);
    hello[24] = (uint8_t)device_id_len;
    if (device_id_len)
        memcpy(hello + PQC_HELLO_FIXED_LEN, device_id, device_id_len);

    /* enc, ctx = SetupBaseS / SetupPSKS(server_pk, info = "pqchannel session v1\0" || prefix) */
    info[0].p = INFO;
    info[0].n = sizeof INFO;          /* includes the NUL */
    info[1].p = hello;
    info[1].n = prefix_len;
    rc = pqc_hpke_setup_sender(&hpke, kem, server_pk + PQC_KEY_HEADER_LEN, hello + prefix_len, info, 2,
                               psk, psk != NULL ? psk_len : 0, psk != NULL ? device_id : NULL,
                               psk != NULL ? device_id_len : 0, rng, rng_ctx);
    if (rc != PQC_OK)
        goto fail;
    pqc_hpke_export(&hpke, EXP_UP, sizeof EXP_UP - 1, k_up, 32);
    pqc_hpke_export(&hpke, EXP_DOWN, sizeof EXP_DOWN - 1, k_down, 32);
    pqc_hpke_export(&hpke, EXP_SID, sizeof EXP_SID - 1, sid, 8);   /* derived session id */
    pqc_wipe(&hpke, sizeof hpke);

    /* key-confirmation tag = AES-256-GCM(k_up, nonce 0, aad = prefix || enc, "") */
    nonce_of(nonce, 0);
    pqc_port_aes_gcm(1, k_up, 32, nonce, hello, prefix_len + kem->enc_len, NULL, 0, NULL, 0,
                     hello + prefix_len + kem->enc_len);
    pqc_session_init_keys(s, sid, k_up, k_down);
    *hello_len = need;
    rc = PQC_OK;
    goto out;

fail:
    pqc_wipe(hello, need);
    pqc_session_wipe(s);
out:
    pqc_wipe(&hpke, sizeof hpke);
    pqc_wipe(k_up, sizeof k_up);
    pqc_wipe(k_down, sizeof k_down);
    pqc_wipe(sid, sizeof sid);
    pqc_wipe(hello_nonce, sizeof hello_nonce);
    pqc_wipe(&sha, sizeof sha);
    pqc_burn_stack(PQC_BURN_CONNECT);   /* SHA-256 / AES / X25519 temporaries of the vendored code */
    return rc;
}

int pqc_session_seal(pqc_session *s,
                     const uint8_t *payload, size_t payload_len,
                     const uint8_t *aad, size_t aad_len,
                     uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint8_t nonce[12];
    uint64_t n;

    if (s == NULL || out == NULL || out_len == NULL || (payload == NULL && payload_len != 0)
        || (aad == NULL && aad_len != 0))
        return PQC_ERR_ARG;
    *out_len = 0;
    if (s->priv_magic != SESSION_MAGIC)
        return PQC_ERR_STATE;
    if ((uint64_t)payload_len > GCM_MAX_LEN || payload_len > SIZE_MAX - PQC_MESSAGE_OVERHEAD)
        return PQC_ERR_ARG;   /* second test: payload_len + overhead must not wrap on 32-bit size_t */
    if (out_cap < PQC_MESSAGE_OVERHEAD || out_cap - PQC_MESSAGE_OVERHEAD < payload_len) {
        *out_len = payload_len + PQC_MESSAGE_OVERHEAD;
        return PQC_ERR_BUFFER;
    }
    n = s->priv_next_up;
    if (n > MAX_COUNTER)
        return PQC_ERR_LIMIT;
    s->priv_next_up = n + 1;

    move_bytes(out + PQC_HEADER_LEN, payload, payload_len);
    out[0] = VERSION;
    out[1] = T_UP;
    memcpy(out + 2, s->priv_session_id, 8);
    put_u64(out + 10, n);
    nonce_of(nonce, n);
    pqc_port_aes_gcm(1, s->priv_k_up, 32, nonce, out, PQC_HEADER_LEN, aad, aad_len,
                     out + PQC_HEADER_LEN, payload_len, out + PQC_HEADER_LEN + payload_len);
    *out_len = payload_len + PQC_MESSAGE_OVERHEAD;
    pqc_burn_stack(PQC_BURN_MESSAGE);
    return PQC_OK;
}

/* replay window, identical to session.py _Window (top = highest counter + 1, 0 = none) */
static int window_check(const pqc_session *s, uint64_t n)
{
    uint64_t d;

    if (n + 1 > s->priv_win_top)
        return PQC_OK;
    d = (s->priv_win_top - 1) - n;
    if (d >= WINDOW || ((s->priv_win_bits >> d) & 1u))
        return PQC_ERR_REPLAY;
    return PQC_OK;
}

static void window_mark(pqc_session *s, uint64_t n)
{
    if (n + 1 > s->priv_win_top) {
        uint64_t shift = n + 1 - s->priv_win_top;
        s->priv_win_bits = shift < WINDOW ? ((s->priv_win_bits << shift) | 1u) : 1u;
        s->priv_win_top = n + 1;
    } else {
        s->priv_win_bits |= ((uint64_t)1) << ((s->priv_win_top - 1) - n);
    }
}

int pqc_session_open(pqc_session *s,
                     const uint8_t *msg, size_t msg_len,
                     const uint8_t *aad, size_t aad_len,
                     uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint8_t hdr[PQC_HEADER_LEN], tag[PQC_TAG_LEN], nonce[12];
    size_t ct_len;
    uint64_t n;
    int rc;

    if (s == NULL || msg == NULL || out_len == NULL || (aad == NULL && aad_len != 0))
        return PQC_ERR_ARG;
    *out_len = 0;
    if (s->priv_magic != SESSION_MAGIC)
        return PQC_ERR_STATE;
    if (msg_len < PQC_MESSAGE_OVERHEAD)
        return PQC_ERR_MALFORMED;
    ct_len = msg_len - PQC_MESSAGE_OVERHEAD;
    if ((uint64_t)ct_len > GCM_MAX_LEN)
        return PQC_ERR_MALFORMED;   /* never let the 32-bit GCM block counter wrap */
    if (out == NULL && ct_len != 0)
        return PQC_ERR_ARG;
    if (out_cap < ct_len) {
        *out_len = ct_len;
        return PQC_ERR_BUFFER;
    }
    n = get_u64(msg + 10);
    if (msg[0] != VERSION || msg[1] != T_DOWN || bytes_differ(msg + 2, s->priv_session_id, 8) || n > MAX_COUNTER)
        return PQC_ERR_MALFORMED;
    rc = window_check(s, n);
    if (rc != PQC_OK)
        return rc;

    /* copy header and tag first: out may overlap msg (in-place use) */
    memcpy(hdr, msg, PQC_HEADER_LEN);
    memcpy(tag, msg + PQC_HEADER_LEN + ct_len, PQC_TAG_LEN);
    move_bytes(out, msg + PQC_HEADER_LEN, ct_len);
    nonce_of(nonce, n);
    if (pqc_port_aes_gcm(0, s->priv_k_down, 32, nonce, hdr, PQC_HEADER_LEN, aad, aad_len, out, ct_len, tag) != 0) {
        pqc_wipe(out, ct_len);
        pqc_burn_stack(PQC_BURN_MESSAGE);
        return PQC_ERR_AUTH;
    }
    window_mark(s, n);
    *out_len = ct_len;
    pqc_burn_stack(PQC_BURN_MESSAGE);
    return PQC_OK;
}

const char *pqc_strerror(int err)
{
    switch (err) {
    case PQC_OK: return "ok";
    case PQC_ERR_ARG: return "invalid argument";
    case PQC_ERR_KEY: return "invalid server public key";
    case PQC_ERR_UNSUPPORTED: return "KEM scheme not supported by this build";
    case PQC_ERR_BUFFER: return "output buffer too small";
    case PQC_ERR_RNG: return "random number generator failed";
    case PQC_ERR_STATE: return "session not connected";
    case PQC_ERR_LIMIT: return "session message limit reached: start a new session";
    case PQC_ERR_MALFORMED: return "message is not for this session or direction";
    case PQC_ERR_AUTH: return "message authentication failed (modified data, wrong key or wrong aad)";
    case PQC_ERR_REPLAY: return "duplicate or too old message";
    default: return "unknown error";
    }
}
