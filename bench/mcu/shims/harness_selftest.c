/* Harness self-test shim: operations whose cost is known by construction.
 *   nop_1000   : exactly 1000 NOPs in inline assembly, plus the call/return of the op
 *   stack_4096 : writes every byte of a 4096-byte stack buffer
 *   mix64      : 64-bit multiply / shift / rotate arithmetic over 4 KiB; output compared with the
 *                host build (checks the emulated integer semantics the crypto code depends on) */
#include <stdint.h>
#include "bench_shim.h"

static uint8_t mix_out[32];

static int op_nop_1000(void)
{
  __asm__ volatile(".rept 1000\n\tnop\n\t.endr" ::: "memory");
  return 0;
}

static int __attribute__((noinline)) op_stack_4096(void)
{
  volatile uint8_t buf[4096];
  uint32_t i, acc = 0;
  for (i = 0; i < sizeof buf; i++) buf[i] = (uint8_t)i;
  for (i = 0; i < sizeof buf; i += 512) acc += buf[i];
  return acc == 0 ? 0 : 0;
}

static int op_mix64(void)
{
  uint64_t h = 0xcbf29ce484222325ull, x = 0x9e3779b97f4a7c15ull;
  uint32_t i;
  for (i = 0; i < 4096; i++)
  {
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;              /* xorshift64 */
    h = (h ^ (x & 0xff)) * 0x100000001b3ull;               /* FNV-1a 64 */
    h = (h << 23) | (h >> 41);
    h += (uint64_t)(uint32_t)x * (uint64_t)(uint32_t)(x >> 32);
  }
  for (i = 0; i < 32; i++) mix_out[i] = (uint8_t)(h >> (8 * (i & 7))) ^ (uint8_t)(i * 37);
  return 0;
}

const bench_op bench_ops[] = {
  {"nop_1000", op_nop_1000, 0},
  {"stack_4096", op_stack_4096, 0},
  {"mix64", op_mix64, 0},
};
const uint32_t bench_n_ops = BENCH_COUNT(bench_ops);
const bench_out bench_outs[] = {{"mix64", mix_out, 32}};
const uint32_t bench_n_outs = BENCH_COUNT(bench_outs);
