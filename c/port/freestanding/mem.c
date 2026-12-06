/*
 * Byte-loop memcpy / memset for the bare-metal link probe only (a real firmware uses its C
 * library's or compiler-rt's optimised versions). SPDX-License-Identifier: Apache-2.0
 */
#include <stddef.h>

void *memcpy(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);

void *memcpy(void *dst, const void *src, size_t n)
{
    volatile unsigned char *d = (volatile unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;

    while (n--)
        *d++ = *s++;
    return dst;
}

void *memset(void *dst, int c, size_t n)
{
    volatile unsigned char *d = (volatile unsigned char *)dst;

    while (n--)
        *d++ = (unsigned char)c;
    return dst;
}
