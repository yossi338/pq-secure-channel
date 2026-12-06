/* Freestanding runtime for the emulated benchmark builds: the few libc functions that compilers
 * and libraries expect. Deliberately simple word-at-a-time-free loops (portable, no alignment
 * tricks), compiled with -fno-builtin so the compiler does not turn them into calls to themselves.
 * Their cost is part of the measured instruction counts, as on a real device with a small libc;
 * newlib-nano / picolibc memcpy would be somewhat faster for large copies. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

void *memcpy(void *dst, const void *src, size_t n)
{
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  while (n--) *d++ = *s++;
  return dst;
}

void *memmove(void *dst, const void *src, size_t n)
{
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  if (d < s) { while (n--) *d++ = *s++; }
  else { while (n--) d[n] = s[n]; }
  return dst;
}

void *memset(void *dst, int c, size_t n)
{
  uint8_t *d = (uint8_t *)dst;
  while (n--) *d++ = (uint8_t)c;
  return dst;
}

int memcmp(const void *a, const void *b, size_t n)
{
  const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
  for (; n; n--, x++, y++)
    if (*x != *y) return (int)*x - (int)*y;
  return 0;
}

size_t strlen(const char *s)
{
  size_t n = 0;
  while (s[n]) n++;
  return n;
}
