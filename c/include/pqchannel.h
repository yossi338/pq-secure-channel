/*
 * pqchannel-c: device side of the pqchannel session protocol v1 (docs/PROTOCOL_SESSION.md).
 *
 * Portable C99, no heap, no stdio. The caller owns all memory: a pqc_session struct (about
 * 100 bytes) plus the hello / message buffers. Thread safety: a session must not be used from two
 * threads at once (no locking inside); different sessions are independent.
 *
 *   pqc_session s;
 *   uint8_t hello[PQC_HELLO_MAX_LEN];
 *   size_t hello_len;
 *   int rc = pqc_session_connect(&s, server_pk, server_pk_len, (const uint8_t *)"meter-0042", 10,
 *                                psk, 32, unix_time_or_0, my_trng, NULL, hello, sizeof hello, &hello_len);
 *   ... send hello ...
 *   rc = pqc_session_seal(&s, payload, n, topic, topic_len, msg, sizeof msg, &msg_len);   // up
 *   rc = pqc_session_open(&s, msg_in, m, topic, topic_len, plain, sizeof plain, &plain_len); // down
 *   pqc_session_wipe(&s);
 *
 * Scope: the device encapsulates to the server's pinned KEM public key; it never decapsulates and
 * never signs. Device authentication on microcontrollers is the per-device PSK (RFC 9180 mode_psk,
 * psk_id = device_id). Signed hellos (Ed25519 + ML-DSA) are not supported here.
 *
 * Status: prototype, not externally reviewed. SPDX-License-Identifier: Apache-2.0
 */
#ifndef PQCHANNEL_H
#define PQCHANNEL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PQC_VERSION_STRING "0.1.0"

/* ---- error codes (all negative; PQC_OK == 0) --------------------------------------------- */
#define PQC_OK               0
#define PQC_ERR_ARG         (-1)  /* NULL pointer, bad length, psk < 32 bytes, psk without device_id */
#define PQC_ERR_KEY         (-2)  /* malformed server public key (header, kind, length, ML-KEM modulus
                                     check, X25519 low-order point) */
#define PQC_ERR_UNSUPPORTED (-3)  /* valid pqchannel key of a scheme this build does not implement */
#define PQC_ERR_BUFFER      (-4)  /* output buffer too small (*out_len is set to the size needed) */
#define PQC_ERR_RNG         (-5)  /* the RNG callback returned non-zero */
#define PQC_ERR_STATE       (-6)  /* session not connected (or wiped) */
#define PQC_ERR_LIMIT       (-7)  /* 2^48 messages sent: start a new session */
#define PQC_ERR_MALFORMED   (-8)  /* too short, wrong version / direction / session id / counter */
#define PQC_ERR_AUTH        (-9)  /* authentication failed (tampered data, wrong key or wrong aad) */
#define PQC_ERR_REPLAY      (-10) /* duplicate or older than the 64-message window (safe to ignore
                                     for at-least-once transports such as MQTT QoS 1) */

/* ---- KEM schemes (pqchannel scheme ids, byte 4 of the key header) ------------------------- */
#define PQC_KEM_XWING      0x14  /* X-Wing = X25519 + ML-KEM-768 (hybrid, default) */
#define PQC_KEM_MLKEM768   0x02  /* ML-KEM-768 (pq) */
#define PQC_KEM_MLKEM1024  0x03  /* ML-KEM-1024 (pq) */
#define PQC_KEM_X25519     0x04  /* DHKEM(X25519) - classical only, not post-quantum; the Python
                                    SessionServer refuses such keys unless allow_classical=True
                                    (tests only) */

/* ---- sizes -------------------------------------------------------------------------------- */
#define PQC_KEY_HEADER_LEN      5                 /* "PQ" 0x01 kind scheme */
#define PQC_HEADER_LEN          18                /* version, type, session_id(8), counter(8) */
#define PQC_TAG_LEN             16
#define PQC_MESSAGE_OVERHEAD    (PQC_HEADER_LEN + PQC_TAG_LEN)   /* 34 bytes per message */
#define PQC_SESSION_ID_LEN      8
#define PQC_PSK_MIN_LEN         32
#define PQC_DEVICE_ID_MAX_LEN   255
#define PQC_KEY_ID_LEN          4                 /* SHA-256(server public key)[:4] in the hello */
#define PQC_HELLO_FIXED_LEN     25                /* bytes before device_id */
/* encapsulation (enc) lengths */
#define PQC_ENC_LEN_XWING       1120
#define PQC_ENC_LEN_MLKEM768    1088
#define PQC_ENC_LEN_MLKEM1024   1568
#define PQC_ENC_LEN_X25519      32
/* hello length for a given scheme enc length and device_id length */
#define PQC_HELLO_LEN(enc_len, id_len) (PQC_HELLO_FIXED_LEN + (id_len) + (enc_len) + PQC_TAG_LEN)
/* worst case over all supported schemes, with the longest device_id (1864 bytes) */
#define PQC_HELLO_MAX_LEN PQC_HELLO_LEN(PQC_ENC_LEN_MLKEM1024, PQC_DEVICE_ID_MAX_LEN)

/*
 * Random number generator supplied by the caller. Must fill out[0..len) with bytes from a
 * cryptographically secure source (hardware TRNG, or a DRBG seeded from one) and return 0;
 * any other return value aborts the operation with PQC_ERR_RNG. Called only from
 * pqc_session_connect (8 bytes hello nonce, then 32 or 64 bytes of KEM randomness).
 */
typedef int (*pqc_rng_fn)(void *ctx, uint8_t *out, size_t len);

/*
 * Session state, allocated by the caller (static, stack or inside your own struct). The fields
 * are private: do not read or write them. Holds the two 32-byte session keys; call
 * pqc_session_wipe() when done.
 */
typedef struct pqc_session {
    uint32_t priv_magic;
    uint8_t  priv_session_id[PQC_SESSION_ID_LEN];
    uint8_t  priv_k_up[32];
    uint8_t  priv_k_down[32];
    uint64_t priv_next_up;     /* next counter to send */
    uint64_t priv_win_top;     /* highest accepted down counter + 1 (0 = none yet) */
    uint64_t priv_win_bits;    /* bit i set = counter (top - i) seen */
} pqc_session;

/*
 * Inspect a server public key in pqchannel's format ("PQ" | 0x01 | 0x01 | scheme | key bytes).
 * On success stores the scheme id (PQC_KEM_*) and enc length; returns PQC_OK,
 * PQC_ERR_KEY or PQC_ERR_UNSUPPORTED. Either output pointer may be NULL.
 */
int pqc_server_key_info(const uint8_t *server_pk, size_t server_pk_len, uint8_t *scheme, size_t *enc_len);

/* Hello size for this key and device_id length, or 0 if the key is not usable. */
size_t pqc_hello_len(const uint8_t *server_pk, size_t server_pk_len, size_t device_id_len);

/*
 * Start a session: writes the hello (send it to the server once, before any message).
 *
 * server_pk     pinned server KEM public key, pqchannel format (from provisioning).
 * device_id     0..255 bytes (NULL allowed when the length is 0). Required with a PSK.
 * psk           NULL for no device authentication, or the device's PSK (>= 32 bytes).
 * timestamp     Unix time in seconds, or 0 for devices without a clock (the server must then run
 *               with max_hello_age=None). Must be < 2^63.
 * rng, rng_ctx  CSPRNG / TRNG callback (see pqc_rng_fn).
 * hello         output buffer, hello_cap >= pqc_hello_len(...); *hello_len receives the length
 *               (or the length needed, with PQC_ERR_BUFFER).
 *
 * On error the session is left wiped (not connected). If randomness or key material was already used
 * (any error other than PQC_ERR_ARG, PQC_ERR_KEY or PQC_ERR_BUFFER) the hello buffer is zeroed; for
 * those three errors nothing has been written to it.
 * Stack: see c/README.md (dominated by ML-KEM encapsulation).
 */
int pqc_session_connect(pqc_session *s,
                        const uint8_t *server_pk, size_t server_pk_len,
                        const uint8_t *device_id, size_t device_id_len,
                        const uint8_t *psk, size_t psk_len,
                        uint64_t timestamp,
                        pqc_rng_fn rng, void *rng_ctx,
                        uint8_t *hello, size_t hello_cap, size_t *hello_len);

/*
 * Encrypt one device -> server ("up") message: out = header(18) || ciphertext || tag(16),
 * *out_len = payload_len + PQC_MESSAGE_OVERHEAD. aad (may be NULL when aad_len == 0) is
 * authenticated but not sent: bind the routing context (e.g. the MQTT topic); the server must
 * pass the same aad. In-place use is allowed with payload == out + PQC_HEADER_LEN; otherwise the
 * buffers must not overlap.
 */
int pqc_session_seal(pqc_session *s,
                     const uint8_t *payload, size_t payload_len,
                     const uint8_t *aad, size_t aad_len,
                     uint8_t *out, size_t out_cap, size_t *out_len);

/*
 * Verify and decrypt one server -> device ("down") message. Checks version, direction, session id,
 * then the replay window (64 messages, reordering inside the window accepted), then the tag.
 * *out_len = msg_len - PQC_MESSAGE_OVERHEAD. On any error nothing is accepted. Decryption happens in
 * out before the tag is checked (needed for in-place use); on PQC_ERR_AUTH out is wiped before
 * returning. On PQC_ERR_MALFORMED, PQC_ERR_REPLAY or PQC_ERR_BUFFER nothing is written to out.
 * In-place use is allowed with out == msg + PQC_HEADER_LEN; otherwise no overlap.
 */
int pqc_session_open(pqc_session *s,
                     const uint8_t *msg, size_t msg_len,
                     const uint8_t *aad, size_t aad_len,
                     uint8_t *out, size_t out_cap, size_t *out_len);

/* Zeroize the session (keys, counters). Safe to call on any pqc_session, connected or not. */
void pqc_session_wipe(pqc_session *s);

/* The session's 8-byte id as carried in every message header, or NULL if not connected. Since wire
 * format v0.6.0 it is derived from the key exchange (HPKE Export "pqchannel session id"); it is not
 * the random hello nonce (hello bytes 2..9). */
const uint8_t *pqc_session_id(const pqc_session *s);

/* sizeof(pqc_session), for FFI bindings. */
size_t pqc_session_size(void);

/* Short static description of an error code (no stdio involved). */
const char *pqc_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* PQCHANNEL_H */
