/*
 * API behaviour tests for pqchannel-c: argument / key / buffer errors, RNG failure, counters and
 * limit, in-place use, replay window (against a direct port of session.py's _Window), malformed
 * messages.
 */
#include "pqc_internal.h"
#include "test_util.h"

static uint8_t g_hello[PQC_HELLO_MAX_LEN];

/* a valid-looking X-Wing key: random ML-KEM part is fine for encapsulation as long as every
 * coefficient is < q; take a real one from a keygen to be safe */
static void make_key(uint8_t scheme, uint8_t *key, size_t *len)
{
    static uint8_t sk[3168];
    uint8_t seed[64];
    size_t i;

    for (i = 0; i < 64; i++)
        seed[i] = (uint8_t)i;
    memcpy(key, "PQ\x01\x01", 4);
    key[4] = scheme;
    switch (scheme) {
    case PQC_KEM_XWING:
        pqc_mlkem768_keypair_derand(key + 5, sk, seed);
        pqc_port_x25519(key + 5 + 1184, seed, (const uint8_t *)"\x09\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
        *len = 5 + 1216;
        break;
    case PQC_KEM_MLKEM768:
        pqc_mlkem768_keypair_derand(key + 5, sk, seed);
        *len = 5 + 1184;
        break;
    case PQC_KEM_MLKEM1024:
        pqc_mlkem1024_keypair_derand(key + 5, sk, seed);
        *len = 5 + 1568;
        break;
    default:
        pqc_port_x25519(key + 5, seed, (const uint8_t *)"\x09\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
        *len = 5 + 32;
    }
}

static int failing_rng(void *ctx, uint8_t *out, size_t len)
{
    int *budget = (int *)ctx;
    if ((*budget)-- <= 0)
        return 1;
    memset(out, 0xA5, len);
    return 0;
}

static void test_connect_errors(void)
{
    static uint8_t key[5 + 1568];
    size_t key_len, hl, i;
    pqc_session s;
    uint8_t psk[32];
    int budget;

    memset(psk, 7, sizeof psk);
    make_key(PQC_KEM_XWING, key, &key_len);
    CHECK(pqc_hello_len(key, key_len, 10) == 25 + 10 + 1120 + 16);
    CHECK(pqc_hello_len(key, key_len, 256) == 0);
    CHECK_RC(pqc_session_connect(NULL, key, key_len, NULL, 0, NULL, 0, 1, test_prng_fn, NULL, g_hello, sizeof g_hello, &hl), PQC_ERR_ARG);
    CHECK_RC(pqc_session_connect(&s, key, key_len, NULL, 0, NULL, 0, 1, NULL, NULL, g_hello, sizeof g_hello, &hl), PQC_ERR_ARG);
    CHECK_RC(pqc_session_connect(&s, key, key_len, NULL, 0, psk, 32, 1, test_prng_fn, NULL, g_hello, sizeof g_hello, &hl), PQC_ERR_ARG);
    CHECK_RC(pqc_session_connect(&s, key, key_len, (const uint8_t *)"d", 1, psk, 31, 1, test_prng_fn, NULL, g_hello, sizeof g_hello, &hl), PQC_ERR_ARG);
    CHECK_RC(pqc_session_connect(&s, key, key_len, NULL, 0, NULL, 0, (uint64_t)1 << 63, test_prng_fn, NULL, g_hello, sizeof g_hello, &hl), PQC_ERR_ARG);
    CHECK_RC(pqc_session_connect(&s, key, key_len, NULL, 3, NULL, 0, 1, test_prng_fn, NULL, g_hello, sizeof g_hello, &hl), PQC_ERR_ARG);
    CHECK_RC(pqc_session_connect(&s, key, key_len - 1, NULL, 0, NULL, 0, 1, test_prng_fn, NULL, g_hello, sizeof g_hello, &hl), PQC_ERR_KEY);
    key[3] = 0x02;   /* a private-key header */
    CHECK_RC(pqc_session_connect(&s, key, key_len, NULL, 0, NULL, 0, 1, test_prng_fn, NULL, g_hello, sizeof g_hello, &hl), PQC_ERR_KEY);
    key[3] = 0x01;
    key[0] = 'X';
    CHECK_RC(pqc_server_key_info(key, key_len, NULL, NULL), PQC_ERR_KEY);
    key[0] = 'P';
    key[4] = 0x15;   /* MLKEM1024-P384: valid pqchannel scheme, not implemented here */
    CHECK_RC(pqc_server_key_info(key, key_len, NULL, NULL), PQC_ERR_UNSUPPORTED);
    key[4] = 0x99;
    CHECK_RC(pqc_server_key_info(key, key_len, NULL, NULL), PQC_ERR_KEY);
    key[4] = PQC_KEM_XWING;

    /* buffer too small: reports the size needed, session not connected */
    CHECK_RC(pqc_session_connect(&s, key, key_len, (const uint8_t *)"dev", 3, NULL, 0, 1, test_prng_fn, NULL, g_hello, 100, &hl), PQC_ERR_BUFFER);
    CHECK(hl == 25 + 3 + 1120 + 16);
    CHECK(pqc_session_id(&s) == NULL);

    /* RNG failure on the first call (session id) and on the second (KEM randomness) */
    for (i = 0; i < 2; i++) {
        size_t k;
        int nonzero = 0;
        budget = (int)i;
        memset(g_hello, 0xEE, sizeof g_hello);
        CHECK_RC(pqc_session_connect(&s, key, key_len, (const uint8_t *)"dev", 3, NULL, 0, 1, failing_rng, &budget,
                                     g_hello, sizeof g_hello, &hl), PQC_ERR_RNG);
        CHECK(pqc_session_id(&s) == NULL);
        for (k = 0; k < 25 + 3 + 1120 + 16; k++)
            nonzero |= g_hello[k];
        CHECK(nonzero == 0);
    }

    /* low-order X25519 point in X-Wing (all-zero u) and DHKEM-X25519: rejected */
    memset(key + 5 + 1184, 0, 32);
    CHECK_RC(pqc_session_connect(&s, key, key_len, NULL, 0, NULL, 0, 1, test_prng_fn, NULL, g_hello, sizeof g_hello, &hl), PQC_ERR_KEY);
    make_key(PQC_KEM_X25519, key, &key_len);
    memset(key + 5, 0, 32);
    key[5] = 1;      /* u = 1 is a low-order point too */
    CHECK_RC(pqc_session_connect(&s, key, key_len, NULL, 0, NULL, 0, 1, test_prng_fn, NULL, g_hello, sizeof g_hello, &hl), PQC_ERR_KEY);

    /* every scheme connects; hello layout */
    {
        static const uint8_t schemes[4] = { PQC_KEM_XWING, PQC_KEM_MLKEM768, PQC_KEM_MLKEM1024, PQC_KEM_X25519 };
        static const size_t encs[4] = { 1120, 1088, 1568, 32 };
        for (i = 0; i < 4; i++) {
            make_key(schemes[i], key, &key_len);
            CHECK_RC(pqc_session_connect(&s, key, key_len, (const uint8_t *)"meter-0042", 10, psk, 32, 1764950400u,
                                         test_prng_fn, NULL, g_hello, sizeof g_hello, &hl), PQC_OK);
            CHECK(hl == 25 + 10 + encs[i] + 16);
            CHECK(g_hello[0] == 1 && g_hello[1] == 1 && g_hello[10] == schemes[i] && g_hello[11] == 1);
            CHECK(g_hello[24] == 10 && memcmp(g_hello + 25, "meter-0042", 10) == 0);
            /* the message session id is derived (HPKE export), not the random hello nonce */
            CHECK(pqc_session_id(&s) != NULL && memcmp(pqc_session_id(&s), g_hello + 2, 8) != 0);
        }
    }
}

/* build a server -> device message the way session.py's ServerSession.seal does */
static size_t make_down(uint8_t *out, const uint8_t k_down[32], const uint8_t sid[8], uint64_t n,
                        const uint8_t *pl, size_t pl_len, const uint8_t *aad, size_t aad_len)
{
    uint8_t nonce[12] = { 0 };
    int i;

    out[0] = 1;
    out[1] = 3;
    memcpy(out + 2, sid, 8);
    for (i = 0; i < 8; i++) {
        out[10 + i] = (uint8_t)(n >> (56 - 8 * i));
        nonce[4 + i] = out[10 + i];
    }
    memcpy(out + 18, pl, pl_len);
    pqc_port_aes_gcm(1, k_down, 32, nonce, out, 18, aad, aad_len, out + 18, pl_len, out + 18 + pl_len);
    return pl_len + 34;
}

/* reference: session.py _Window */
typedef struct { int64_t top; uint64_t bits; } ref_window;
static int ref_check(const ref_window *w, int64_t n)
{
    if (n > w->top) return 0;
    if (w->top - n >= 64 || ((w->bits >> (w->top - n)) & 1)) return -1;
    return 0;
}
static void ref_mark(ref_window *w, int64_t n)
{
    if (n > w->top) {
        int64_t shift = n - w->top;
        w->bits = shift < 64 ? ((w->bits << shift) | 1) : 1;
        w->top = n;
    } else {
        w->bits |= (uint64_t)1 << (w->top - n);
    }
}

static void test_messages(void)
{
    uint8_t sid[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, kup[32], kdown[32], msg[512], out[512], pl[100];
    size_t ml, ol, i;
    pqc_session s;
    ref_window ref = { -1, 0 };

    memset(kup, 0x11, 32);
    memset(kdown, 0x22, 32);
    for (i = 0; i < sizeof pl; i++)
        pl[i] = (uint8_t)i;

    /* not connected */
    memset(&s, 0, sizeof s);
    CHECK_RC(pqc_session_seal(&s, pl, 5, NULL, 0, out, sizeof out, &ol), PQC_ERR_STATE);
    CHECK_RC(pqc_session_open(&s, msg, 40, NULL, 0, out, sizeof out, &ol), PQC_ERR_STATE);

    pqc_session_init_keys(&s, sid, kup, kdown);
    /* seal: counters 1, 2, ...; buffer checks; in-place */
    CHECK_RC(pqc_session_seal(&s, pl, 10, NULL, 0, out, 43, &ol), PQC_ERR_BUFFER);
    CHECK(ol == 44);
    /* review: payload_len + overhead must never wrap (32-bit size_t), and too long is ARG, not BUFFER;
       the buffers are never touched for these lengths */
    CHECK_RC(pqc_session_seal(&s, pl, SIZE_MAX - 10, NULL, 0, out, sizeof out, &ol), PQC_ERR_ARG);
    CHECK(ol == 0);
    CHECK_RC(pqc_session_seal(&s, pl, SIZE_MAX - PQC_MESSAGE_OVERHEAD + 1, NULL, 0, out, sizeof out, &ol), PQC_ERR_ARG);
    /* open of a SIZE_MAX-byte message: with 64-bit size_t the ciphertext exceeds the GCM limit
       (MALFORMED); with 32-bit size_t it is exactly the longest message seal can produce, so the
       answer is BUFFER with the needed size (found by running these tests on Cortex-M under QEMU) */
#if SIZE_MAX > 0xFFFFFFFFu
    CHECK_RC(pqc_session_open(&s, msg, SIZE_MAX, NULL, 0, out, sizeof out, &ol), PQC_ERR_MALFORMED);
    CHECK(ol == 0);
#else
    CHECK_RC(pqc_session_open(&s, msg, SIZE_MAX, NULL, 0, out, sizeof out, &ol), PQC_ERR_BUFFER);
    CHECK(ol == SIZE_MAX - PQC_MESSAGE_OVERHEAD);
#endif
    CHECK_RC(pqc_session_seal(&s, pl, 10, NULL, 0, out, 44, &ol), PQC_OK);
    CHECK(ol == 44 && out[1] == 2 && out[17] == 1);
    memcpy(msg, out, ol);
    memcpy(out + 18, pl, 10);   /* in place: payload already at out + 18 */
    CHECK_RC(pqc_session_seal(&s, out + 18, 10, NULL, 0, out, sizeof out, &ol), PQC_OK);
    CHECK(out[17] == 2);
    {   /* same payload, counter 2, must differ from counter 1 only by counter/ciphertext/tag */
        uint8_t nonce[12] = { 0 };
        nonce[11] = 2;
        CHECK_RC(pqc_port_aes_gcm(0, kup, 32, nonce, out, 18, NULL, 0, out + 18, 10, out + 28), 0);
        CHECK_MEM(out + 18, pl, 10);
    }
    CHECK_RC(pqc_session_seal(&s, NULL, 0, (const uint8_t *)"t", 1, out, sizeof out, &ol), PQC_OK);
    CHECK(ol == PQC_MESSAGE_OVERHEAD);
    /* counter limit: 2^48 - 1 is the last usable counter */
    s.priv_next_up = (((uint64_t)1) << 48) - 1;
    CHECK_RC(pqc_session_seal(&s, pl, 1, NULL, 0, out, sizeof out, &ol), PQC_OK);
    CHECK_RC(pqc_session_seal(&s, pl, 1, NULL, 0, out, sizeof out, &ol), PQC_ERR_LIMIT);

    /* open: malformed */
    ml = make_down(msg, kdown, sid, 0, pl, 20, (const uint8_t *)"a", 1);
    CHECK_RC(pqc_session_open(&s, msg, 33, (const uint8_t *)"a", 1, out, sizeof out, &ol), PQC_ERR_MALFORMED);
    msg[0] = 2;
    CHECK_RC(pqc_session_open(&s, msg, ml, (const uint8_t *)"a", 1, out, sizeof out, &ol), PQC_ERR_MALFORMED);
    msg[0] = 1; msg[1] = 2;
    CHECK_RC(pqc_session_open(&s, msg, ml, (const uint8_t *)"a", 1, out, sizeof out, &ol), PQC_ERR_MALFORMED);
    msg[1] = 3; msg[9] ^= 1;
    CHECK_RC(pqc_session_open(&s, msg, ml, (const uint8_t *)"a", 1, out, sizeof out, &ol), PQC_ERR_MALFORMED);
    msg[9] ^= 1;
    CHECK_RC(pqc_session_open(&s, msg, ml, (const uint8_t *)"a", 1, out, 19, &ol), PQC_ERR_BUFFER);
    CHECK(ol == 20);
    CHECK_RC(pqc_session_open(&s, msg, ml, NULL, 0, out, sizeof out, &ol), PQC_ERR_AUTH);
    /* failed auth leaves the window untouched: the genuine message is still accepted, in place */
    CHECK_RC(pqc_session_open(&s, msg, ml, (const uint8_t *)"a", 1, msg + 18, ml - 18, &ol), PQC_OK);
    CHECK(ol == 20);
    CHECK_MEM(msg + 18, pl, 20);
    ref_mark(&ref, 0);
    ml = make_down(msg, kdown, sid, (((uint64_t)1) << 48), pl, 1, NULL, 0);
    CHECK_RC(pqc_session_open(&s, msg, ml, NULL, 0, out, sizeof out, &ol), PQC_ERR_MALFORMED);

    /* replay window vs. the reference model, random counters around a moving top */
    {
        int64_t top = 0;
        int k;
        for (k = 0; k < 20000; k++) {
            uint8_t r[2];
            int64_t n;
            int want, got;
            test_prng_fn(NULL, r, 2);
            if (r[0] < 40)
                n = top + 1 + r[1] % 80;           /* jump ahead, sometimes beyond the window */
            else
                n = top - (int64_t)(r[1] % 70);    /* reorder / duplicate / too old */
            if (n < 0)
                n = 0;
            want = ref_check(&ref, n) == 0 ? PQC_OK : PQC_ERR_REPLAY;
            ml = make_down(msg, kdown, sid, (uint64_t)n, pl, 3, NULL, 0);
            got = pqc_session_open(&s, msg, ml, NULL, 0, out, sizeof out, &ol);
            CHECK(got == want);
            if (want == PQC_OK) {
                ref_mark(&ref, n);
                if (n > top)
                    top = n;
            }
        }
        CHECK(s.priv_win_top == (uint64_t)ref.top + 1 && s.priv_win_bits == ref.bits);
    }

    pqc_session_wipe(&s);
    {
        const uint8_t *p = (const uint8_t *)&s;
        int nz = 0;
        for (i = 0; i < sizeof s; i++)
            nz |= p[i];
        CHECK(nz == 0);
    }
    CHECK(pqc_session_size() == sizeof(pqc_session));
    CHECK(strcmp(pqc_strerror(PQC_ERR_REPLAY), "duplicate or too old message") == 0);
    CHECK(strcmp(pqc_strerror(12345), "unknown error") == 0);
}

int main(void)
{
    test_connect_errors();
    test_messages();
    return test_report("test_unit");
}
