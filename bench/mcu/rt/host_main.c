/* Host-native runner for a benchmark shim.
 *   host_runner verify          -> JSON {"ops": {name: rc}, "outs": {name: hex}} (one pass, table order)
 *   host_runner time <min_ms>   -> JSON {name: {"median_ns", "p95_ns", "iters"}} per op
 * Timing: one verification pass first (state set up in table order), then each op that is not
 * BENCH_NOREPEAT is looped: warm-up, then samples of batches until min_ms elapsed. */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "bench_shim.h"

static uint64_t now_ns(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b)
{
  uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return x < y ? -1 : x > y;
}

#define MAX_SAMPLES 4096

int main(int argc, char **argv)
{
  uint32_t i, j;
  int rcs[256];
  if (argc < 2) { fprintf(stderr, "usage: %s verify|time <min_ms>\n", argv[0]); return 2; }
  for (i = 0; i < bench_n_ops; i++) rcs[i] = bench_ops[i].fn();
  if (strcmp(argv[1], "verify") == 0)
  {
    printf("{\"ops\": {");
    for (i = 0; i < bench_n_ops; i++) printf("%s\"%s\": %d", i ? ", " : "", bench_ops[i].name, rcs[i]);
    printf("}, \"outs\": {");
    for (i = 0; i < bench_n_outs; i++)
    {
      const uint8_t *p = (const uint8_t *)bench_outs[i].data;
      printf("%s\"%s\": \"", i ? ", " : "", bench_outs[i].name);
      for (j = 0; j < bench_outs[i].len; j++) printf("%02x", p[j]);
      printf("\"");
    }
    printf("}}\n");
    return 0;
  }
  if (strcmp(argv[1], "time") == 0)
  {
    double min_ms = argc > 2 ? atof(argv[2]) : 300.0;
    static uint64_t samples[MAX_SAMPLES];
    int first = 1;
    printf("{");
    for (i = 0; i < bench_n_ops; i++)
    {
      uint64_t t0, t, batch = 1, n = 0, total_iters = 0;
      if (bench_ops[i].flags & (BENCH_SETUP | BENCH_NOREPEAT)) continue;
      /* warm-up and batch sizing: aim for samples of >= 20 us */
      for (;;)
      {
        t0 = now_ns();
        for (j = 0; j < batch; j++) bench_ops[i].fn();
        t = now_ns() - t0;
        if (t >= 20000 || batch >= (1u << 20)) break;
        batch *= 2;
      }
      t0 = now_ns();
      while (n < MAX_SAMPLES && (n < 15 || (double)(now_ns() - t0) < min_ms * 1e6))
      {
        uint64_t s = now_ns();
        for (j = 0; j < batch; j++) bench_ops[i].fn();
        samples[n++] = (now_ns() - s) / batch;
        total_iters += batch;
      }
      qsort(samples, n, sizeof samples[0], cmp_u64);
      printf("%s\"%s\": {\"median_ns\": %llu, \"p95_ns\": %llu, \"samples\": %llu, \"batch\": %llu, \"iters\": %llu}",
             first ? "" : ", ", bench_ops[i].name, (unsigned long long)samples[n / 2],
             (unsigned long long)samples[(n * 95) / 100 < n ? (n * 95) / 100 : n - 1],
             (unsigned long long)n, (unsigned long long)batch, (unsigned long long)total_iters);
      first = 0;
    }
    printf("}\n");
    return 0;
  }
  return 2;
}
