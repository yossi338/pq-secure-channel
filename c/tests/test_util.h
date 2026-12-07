/* Test helpers (hosted: stdio / stdlib allowed here, never in the library). */
#ifndef PQC_TEST_UTIL_H
#define PQC_TEST_UTIL_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks, g_failures;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        g_checks++;                                                                    \
        if (!(cond)) {                                                                 \
            g_failures++;                                                              \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond);   \
        }                                                                              \
    } while (0)

#define CHECK_RC(expr, want)                                                           \
    do {                                                                               \
        int rc_ = (expr);                                                              \
        g_checks++;                                                                    \
        if (rc_ != (want)) {                                                           \
            g_failures++;                                                              \
            fprintf(stderr, "%s:%d: %s returned %d, want %d\n", __FILE__, __LINE__, #expr, rc_, (want)); \
        }                                                                              \
    } while (0)

#define CHECK_MEM(a, b, n) CHECK(memcmp((a), (b), (n)) == 0)

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode hex into a fresh heap buffer (never NULL); *len = byte length. */
static uint8_t *unhex(const char *hex, size_t *len)
{
    size_t n = hex ? strlen(hex) / 2 : 0, i;
    uint8_t *out = (uint8_t *)malloc(n ? n : 1);

    if (out == NULL) { perror("malloc"); exit(2); }
    for (i = 0; i < n; i++)
        out[i] = (uint8_t)(hexval(hex[2 * i]) << 4 | hexval(hex[2 * i + 1]));
    if (len) *len = n;
    return out;
}

/* Deterministic "RNG" for known-answer tests: hands out a fixed byte string, fails when empty. */
typedef struct {
    const uint8_t *data;
    size_t len, pos;
    int calls;
} fixed_rng;

static int fixed_rng_fn(void *ctx, uint8_t *out, size_t len)
{
    fixed_rng *r = (fixed_rng *)ctx;

    r->calls++;
    if (r->len - r->pos < len)
        return -1;
    memcpy(out, r->data + r->pos, len);
    r->pos += len;
    return 0;
}

/* Simple non-cryptographic PRNG for tests only (xorshift64*). */
static uint64_t g_prng_state = 0x9E3779B97F4A7C15ull;
static int test_prng_fn(void *ctx, uint8_t *out, size_t len)
{
    size_t i;
    (void)ctx;
    for (i = 0; i < len; i++) {
        g_prng_state ^= g_prng_state >> 12;
        g_prng_state ^= g_prng_state << 25;
        g_prng_state ^= g_prng_state >> 27;
        out[i] = (uint8_t)((g_prng_state * 0x2545F4914F6CDD1Dull) >> 56);
    }
    return 0;
}

static int test_report(const char *name)
{
    printf("%s: %d checks, %d failures\n", name, g_checks, g_failures);
    return g_failures ? 1 : 0;
}

#endif
