/* Minimal mbedTLS 3.6 configuration for the pqchannel session device port:
 * SHA-256 + HMAC (for HPKE's HKDF-SHA256) and AES-256-GCM. Nothing else. */
#ifndef PQ_MBEDTLS_CONFIG_H
#define PQ_MBEDTLS_CONFIG_H

#define MBEDTLS_SHA256_C
#define MBEDTLS_MD_C
#define MBEDTLS_AES_C
#define MBEDTLS_GCM_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_AES_ROM_TABLES      /* tables in flash, not RAM */
#define MBEDTLS_AES_FEWER_TABLES    /* 2 KB of tables instead of 8 KB */
#define MBEDTLS_SHA256_SMALLER      /* smaller, slower SHA-256 */
#define MBEDTLS_AES_ONLY_ENCRYPT    /* GCM only needs the forward cipher */
#define MBEDTLS_GCM_LARGE_TABLE_DISABLED

#endif
