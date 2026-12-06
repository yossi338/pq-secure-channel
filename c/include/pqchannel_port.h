/*
 * pqchannel-c platform hooks: swap in hardware SHA-256, AES-GCM or X25519.
 *
 * The default implementations (src/pqc_port_default.c) use vendored BearSSL constant-time code.
 * To use an accelerator (STM32 CRYP/HASH, nRF CC310/CC312, ESP32 AES/SHA, a secure element ...):
 *   1. compile the library with -DPQC_PORT_CUSTOM_SHA256 and/or -DPQC_PORT_CUSTOM_AESGCM and/or
 *      -DPQC_PORT_CUSTOM_X25519 (the matching default code is then left out), and
 *   2. provide the functions below in your own source file, with exactly these semantics.
 * With PQC_PORT_CUSTOM_SHA256, also define PQC_PORT_SHA256_CTX_SIZE (bytes of state you need).
 * Re-run the KAT tests (make -C c test) against your port: they cover every function here.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef PQCHANNEL_PORT_H
#define PQCHANNEL_PORT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef PQC_PORT_SHA256_CTX_SIZE
#define PQC_PORT_SHA256_CTX_SIZE 128   /* >= sizeof(br_sha256_context) on 32- and 64-bit hosts */
#endif

/* Opaque SHA-256 state; aligned for any implementation. */
typedef union {
    uint64_t align_u64;
    void *align_ptr;
    uint8_t bytes[PQC_PORT_SHA256_CTX_SIZE];
} pqc_sha256_ctx;

/* SHA-256 (FIPS 180-4). Streaming; final() writes 32 bytes. The library wipes ctx afterwards. */
void pqc_port_sha256_init(pqc_sha256_ctx *ctx);
void pqc_port_sha256_update(pqc_sha256_ctx *ctx, const uint8_t *data, size_t len);
void pqc_port_sha256_final(pqc_sha256_ctx *ctx, uint8_t out[32]);

/*
 * AES-GCM with a 96-bit nonce and 128-bit tag, key_len 16 or 32 (the protocol uses 32; 16 only
 * for the RFC 9180 test vectors). Authenticated data = aad1 || aad2 (either may be empty/NULL).
 * Works in place on buf[0..len).
 *   encrypt != 0: encrypt buf, write tag; return 0.
 *   encrypt == 0: decrypt buf, compare tag in constant time; return 0 if equal, -1 otherwise
 *                 (the library zeroes buf on failure).
 */
int pqc_port_aes_gcm(int encrypt, const uint8_t *key, size_t key_len, const uint8_t nonce[12],
                     const uint8_t *aad1, size_t aad1_len, const uint8_t *aad2, size_t aad2_len,
                     uint8_t *buf, size_t len, uint8_t tag[16]);

/*
 * X25519 (RFC 7748): out = X25519(scalar, point), little-endian byte strings, scalar clamped by
 * the implementation, top bit of point ignored. Must be constant time in scalar. Returns 0.
 * (The library itself rejects an all-zero result.)
 */
int pqc_port_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);

#ifdef __cplusplus
}
#endif

#endif /* PQCHANNEL_PORT_H */
