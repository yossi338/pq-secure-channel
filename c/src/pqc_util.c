/* SPDX-License-Identifier: Apache-2.0 */
#include "pqc_internal.h"

/* memset through a volatile function pointer: the call cannot be elided as a dead store. */
static void *(*const volatile pqc_memset_v)(void *, int, size_t) = memset;

void pqc_wipe(void *p, size_t n)
{
    if (p != NULL && n != 0)
        pqc_memset_v(p, 0, n);
}

#ifndef PQC_BURN_CHUNK
#define PQC_BURN_CHUNK 256
#endif

#if PQC_CONFIG_BURN_STACK
/* Recursion keeps each frame small; every level clears a volatile buffer and touches it again
 * after the recursive call, so frames cannot be merged by tail-call optimisation. */
static void pqc_burn_stack_rec(size_t n, volatile uint8_t *sink)
{
    volatile uint32_t buf[PQC_BURN_CHUNK / 4];
    size_t i;

    for (i = 0; i < PQC_BURN_CHUNK / 4; i++)
        buf[i] = 0;
    *sink ^= (uint8_t)buf[0];
    if (n > PQC_BURN_CHUNK)
        pqc_burn_stack_rec(n - PQC_BURN_CHUNK, sink);
    *sink ^= (uint8_t)buf[PQC_BURN_CHUNK / 4 - 1];   /* access after the call: no tail-call frame reuse */
}
#endif

void pqc_burn_stack(size_t n)
{
#if PQC_CONFIG_BURN_STACK
    volatile uint8_t sink = 0;
    pqc_burn_stack_rec(n, &sink);
#else
    (void)n;
#endif
}

uint32_t pqc_ct_is_zero(const uint8_t *p, size_t n)
{
    uint32_t acc = 0;
    size_t i;

    for (i = 0; i < n; i++)
        acc |= p[i];
    /* acc in [0, 255]: (acc - 1) >> 31 is 1 iff acc == 0 */
    return (uint32_t)((acc - 1u) >> 31);
}
