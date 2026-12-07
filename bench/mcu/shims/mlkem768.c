/* Benchmark shim: mlkem-native ML-KEM-768 (portable C, no native backend), deterministic APIs.
 * Inputs: keypair seed d||z = 00 01 .. 3f, encapsulation message m = 80 81 .. 9f. */
#include <stdint.h>
#include "bench_shim.h"
#include "mlkem_native.h"

#define PK MLKEM768_PUBLICKEYBYTES
#define SK MLKEM768_SECRETKEYBYTES
#define CT MLKEM768_CIPHERTEXTBYTES

static uint8_t pk[PK], sk[SK], ct[CT], ss_enc[32], ss_dec[32];
static uint8_t coins[64], msg[32];

static int op_init(void)
{
  int i;
  for (i = 0; i < 64; i++) coins[i] = (uint8_t)i;
  for (i = 0; i < 32; i++) msg[i] = (uint8_t)(0x80 + i);
  return 0;
}
static int op_keypair(void) { return PQCP_MLKEM_NATIVE_MLKEM768_keypair_derand(pk, sk, coins); }
static int op_enc(void) { return PQCP_MLKEM_NATIVE_MLKEM768_enc_derand(ct, ss_enc, pk, msg); }
static int op_dec(void) { return PQCP_MLKEM_NATIVE_MLKEM768_dec(ss_dec, ct, sk); }

const bench_op bench_ops[] = {
  {"init", op_init, BENCH_SETUP},
  {"keypair", op_keypair, 0},
  {"encaps", op_enc, 0},
  {"decaps", op_dec, 0},
};
const uint32_t bench_n_ops = BENCH_COUNT(bench_ops);
const bench_out bench_outs[] = {
  {"pk", pk, PK}, {"sk", sk, SK}, {"ct", ct, CT}, {"ss_enc", ss_enc, 32}, {"ss_dec", ss_dec, 32},
};
const uint32_t bench_n_outs = BENCH_COUNT(bench_outs);
