/* Contract between a benchmark shim and the two runners (Unicorn emulator, host-native).
 *
 * A shim (bench/mcu/shims/<target>.c) defines:
 *   - bench_ops[]  : operations, run in table order, each once per emulator pass. Every op is a
 *                    no-argument function returning 0 on success; inputs are fixed (deterministic)
 *                    static data inside the shim, outputs go to static buffers.
 *   - bench_outs[] : output buffers compared byte for byte between emulated and host builds.
 * Ops flagged BENCH_SETUP run but are not reported (e.g. preparing state for a later op).
 * Ops flagged BENCH_NOREPEAT are not looped by the host timer (they change state that a repeat
 * would invalidate); give such ops a repeatable twin if host timing matters.
 * The emulator measures each op separately: executed instructions and peak stack (stack is
 * repainted before every op). No heap: the runtime provides no malloc. */
#ifndef BENCH_SHIM_H
#define BENCH_SHIM_H
#include <stdint.h>

#define BENCH_SETUP 1u
#define BENCH_NOREPEAT 2u

typedef int (*bench_fn)(void);
typedef struct { const char *name; bench_fn fn; uint32_t flags; } bench_op;
typedef struct { const char *name; const void *data; uint32_t len; } bench_out;

extern const bench_op bench_ops[];
extern const uint32_t bench_n_ops;
extern const bench_out bench_outs[];
extern const uint32_t bench_n_outs;

#define BENCH_COUNT(a) ((uint32_t)(sizeof(a) / sizeof((a)[0])))
#endif
