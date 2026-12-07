/* Benchmarks for the device port under QEMU: each operation runs between bench_start() and bench_stop();
 * the insncount QEMU plugin records instructions executed in between. Stack high-water per op is measured
 * here by stack painting. Prints "BENCH <name> stack=<bytes>" in the same order as the plugin's lines. */
#include <stdio.h>
#include <string.h>

#include "monocypher.h"
#include "mlkem_native.h"
#include "pqs.h"

void stack_paint(void);
unsigned stack_high_water(void);
__attribute__((noinline)) void bench_start(void) { __asm volatile("nop"); }
__attribute__((noinline)) void bench_stop(void) { __asm volatile("nop"); }

static uint8_t pk[PQS_XWING_PK_LEN], ct[PQS_XWING_CT_LEN], mpk[1184], msk[2400], mct[1088];
static uint8_t hello[1400], msg[400], pt[400];
static uint8_t seed[32] = {1, 2, 3}, coins[64] = {4, 5, 6}, rnd[PQS_RAND_LEN] = {7, 8, 9}, psk[32] = {10};
static uint8_t ss[32], x[32] = {11}, xp[32];
static pqs_device dev, dev2;
static size_t hl, ml, pl;
static int rc;

#define BENCH(name, stmt)                                                                    \
    do {                                                                                     \
        stack_paint();                                                                       \
        bench_start();                                                                       \
        stmt;                                                                                \
        bench_stop();                                                                        \
        printf("BENCH %-28s stack=%u rc=%d\n", name, stack_high_water() - base, rc);         \
    } while (0)

int main(void) {
    stack_paint();
    unsigned base = stack_high_water(); /* stack already used by startup + main's frame */
    static const uint8_t id[] = "meter-0042";
    uint8_t aad[] = "dev/meter-0042/up";
    uint8_t payload[256];
    memset(payload, 'A', sizeof payload);
    xwing_public_key(pk, seed); /* server key (setup, not measured) */
    crypto_x25519_public_key(xp, seed);

    BENCH("mlkem768_keypair_derand", rc = mlkem_keypair_derand(mpk, msk, coins));
    BENCH("mlkem768_enc_derand", rc = mlkem_enc_derand(mct, ss, mpk, coins));
    BENCH("mlkem768_dec", rc = mlkem_dec(ss, mct, msk));
    BENCH("x25519_scalarmult", (crypto_x25519(ss, x, xp), rc = 0));
    BENCH("xwing_encaps (device)", rc = xwing_encaps_derand(ct, ss, pk, coins));
    BENCH("xwing_decaps (server)", rc = xwing_decaps(ss, ct, seed));
    BENCH("pqs_connect psk (hello)", rc = pqs_connect(&dev, hello, sizeof hello, &hl, pk, id, 10, psk, 1764950400, rnd));
    BENCH("pqs_seal 32B", rc = pqs_seal(&dev, msg, sizeof msg, &ml, payload, 32, aad, sizeof aad - 1));
    BENCH("pqs_seal 256B", rc = pqs_seal(&dev, msg, sizeof msg, &ml, payload, 256, aad, sizeof aad - 1));
    /* down message for open: sealed by the "server" side with k_down */
    dev2 = dev;
    pqs_msg_seal_raw(dev.k_down, 0x03, dev.sid, 5, msg, payload, 32, aad, sizeof aad - 1);
    BENCH("pqs_open 32B", rc = pqs_open(&dev2, pt, sizeof pt, &pl, msg, 32 + PQS_OVERHEAD, aad, sizeof aad - 1));
    printf("hello_len=%u msg_overhead=%d\n", (unsigned)hl, PQS_OVERHEAD);
    return 0;
}
