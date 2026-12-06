/*
 * Peak stack use of the public API on this host, by stack painting: fill a region below the
 * caller with a pattern, run the call, count how much of the pattern was overwritten.
 * Host numbers (x86-64 / AArch64) are an approximation for 32-bit MCUs; see c/README.md.
 * Not meaningful under AddressSanitizer.
 */
#include <stdio.h>
#include <string.h>

#include "pqc_internal.h"
#include "test_util.h"

#define PAINT 65536
#define NOINLINE __attribute__((noinline))

/* painting reads deliberately uninitialised stack */
#pragma GCC diagnostic ignored "-Wuninitialized"
#pragma GCC diagnostic ignored "-Wunused-but-set-variable"
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
static NOINLINE void paint(void)
{
    volatile uint8_t buf[PAINT];
    size_t i;
    for (i = 0; i < PAINT; i++)
        buf[i] = 0xA5;
}

static NOINLINE size_t measure(void)
{
    volatile uint8_t buf[PAINT];
    size_t i, run = 0;
    /* skip this frame's own header region at the top; find the deepest overwritten byte */
    for (i = 0; i < PAINT; i++) {
        if (buf[i] != 0xA5)
            break;
        run++;
    }
    return PAINT - run;
}

static uint8_t g_key[5 + 1568], g_hello[PQC_HELLO_MAX_LEN], g_msg[256], g_out[256];
static pqc_session g_s;
static size_t g_key_len, g_n, g_m;

static NOINLINE void do_connect(void)
{
    static const uint8_t psk[32] = { 3 };
    pqc_session_connect(&g_s, g_key, g_key_len, (const uint8_t *)"meter-0042", 10, psk, 32, 1764950400u,
                        test_prng_fn, NULL, g_hello, sizeof g_hello, &g_n);
}

static NOINLINE void do_seal(void)
{
    pqc_session_seal(&g_s, (const uint8_t *)"0123456789abcdef0123", 20, (const uint8_t *)"topic", 5, g_msg,
                     sizeof g_msg, &g_m);
}

static NOINLINE void do_open(void)
{
    size_t n;
    g_msg[1] = 3;    /* fails authentication, but runs the full decrypt path */
    pqc_session_open(&g_s, g_msg, g_m, NULL, 0, g_out, sizeof g_out, &n);
}

static size_t probe(void (*fn)(void))
{
    size_t base, used;
    paint();
    base = measure();     /* noise of measure() itself */
    paint();
    fn();
    used = measure();
    return used > base ? used - base : 0;
}

int main(void)
{
    static const struct { uint8_t id; const char *name; } schemes[] = {
        { PQC_KEM_XWING, "X-Wing" }, { PQC_KEM_MLKEM768, "ML-KEM-768" }, { PQC_KEM_MLKEM1024, "ML-KEM-1024" },
        { PQC_KEM_X25519, "DHKEM-X25519" } };
    static uint8_t sk[3168];
    uint8_t seed[64];
    size_t i;

    memset(seed, 7, sizeof seed);
    for (i = 0; i < sizeof schemes / sizeof schemes[0]; i++) {
        memcpy(g_key, "PQ\x01\x01", 4);
        g_key[4] = schemes[i].id;
        if (schemes[i].id == PQC_KEM_MLKEM1024) {
            pqc_mlkem1024_keypair_derand(g_key + 5, sk, seed);
            g_key_len = 5 + 1568;
        } else if (schemes[i].id == PQC_KEM_X25519) {
            memcpy(g_key + 5, "\x09", 1);
            memset(g_key + 6, 0, 31);
            g_key_len = 5 + 32;
        } else {
            pqc_mlkem768_keypair_derand(g_key + 5, sk, seed);
            memcpy(g_key + 5 + 1184, "\x09", 1);
            memset(g_key + 5 + 1185, 0, 31);
            g_key_len = 5 + (schemes[i].id == PQC_KEM_XWING ? 1216 : 1184);
        }
        printf("connect %-13s peak stack ~%6u bytes\n", schemes[i].name, (unsigned)probe(do_connect));
    }
    printf("seal (20 B payload)   peak stack ~%6u bytes\n", (unsigned)probe(do_seal));
    printf("open (20 B payload)   peak stack ~%6u bytes\n", (unsigned)probe(do_open));
    return 0;
}
