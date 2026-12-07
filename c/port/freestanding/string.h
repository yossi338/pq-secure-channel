/*
 * Minimal <string.h> for bare-metal builds without a C library's headers (used by
 * `make -C c cortex-m` with zig cc). pqchannel-c and the vendored code only need these four;
 * the final link must provide them (newlib / picolibc / compiler-rt / your own).
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef PQC_FREESTANDING_STRING_H
#define PQC_FREESTANDING_STRING_H
#include <stddef.h>
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
#endif
