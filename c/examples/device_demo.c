/*
 * Host demo: what a device sends. Generates a throwaway X-Wing server key (only possible here
 * because the host build includes the test helpers; a real device gets the server public key
 * from provisioning), connects, seals a few messages and prints the sizes.
 *
 *   make -C c && ./c/build/device_demo
 *
 * The RNG below reads /dev/urandom. On a microcontroller use the hardware TRNG (or a DRBG seeded
 * from it) - never rand() or a fixed seed.
 */
#include <stdio.h>
#include <string.h>

#include "pqchannel.h"
#include "pqc_internal.h"   /* demo only: key generation helpers */

static int urandom_rng(void *ctx, uint8_t *out, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    size_t got;

    (void)ctx;
    if (f == NULL)
        return -1;
    got = fread(out, 1, len, f);
    fclose(f);
    return got == len ? 0 : -1;
}

int main(void)
{
    static uint8_t server_pk[5 + 1216], skm[2400], hello[PQC_HELLO_MAX_LEN];
    static const uint8_t base[32] = { 9 };
    uint8_t seed[96], psk[32], msg[256], back[256];
    const char *device_id = "meter-0042";
    const char *topic = "dev/meter-0042/up";
    const char *payload = "{\"kwh\": 12.7}";
    pqc_session s;
    size_t hello_len, msg_len, i;
    int rc;

    /* throwaway server key pair (X-Wing: pk = ML-KEM-768 ek || X25519 pk) */
    if (urandom_rng(NULL, seed, sizeof seed) || urandom_rng(NULL, psk, sizeof psk))
        return 1;
    memcpy(server_pk, "PQ\x01\x01\x14", 5);
    pqc_mlkem768_keypair_derand(server_pk + 5, skm, seed);
    pqc_port_x25519(server_pk + 5 + 1184, seed + 64, base);

    rc = pqc_session_connect(&s, server_pk, sizeof server_pk, (const uint8_t *)device_id, strlen(device_id),
                             psk, sizeof psk, 1764950400u, urandom_rng, NULL, hello, sizeof hello, &hello_len);
    if (rc != PQC_OK) {
        printf("connect: %s\n", pqc_strerror(rc));
        return 1;
    }
    printf("pqchannel-c %s, X-Wing + PSK\n", PQC_VERSION_STRING);
    printf("hello: %u bytes (25 + device_id %u + enc %u + tag 16)\n", (unsigned)hello_len,
           (unsigned)strlen(device_id), (unsigned)PQC_ENC_LEN_XWING);
    printf("session id: ");
    for (i = 0; i < 8; i++)
        printf("%02x", pqc_session_id(&s)[i]);
    printf("\n");
    for (i = 0; i < 3; i++) {
        rc = pqc_session_seal(&s, (const uint8_t *)payload, strlen(payload), (const uint8_t *)topic,
                              strlen(topic), msg, sizeof msg, &msg_len);
        if (rc != PQC_OK)
            return 1;
        printf("message %u: payload %u bytes -> %u bytes on the wire (overhead %u)\n", (unsigned)(i + 1),
               (unsigned)strlen(payload), (unsigned)msg_len, (unsigned)(msg_len - strlen(payload)));
    }
    /* a down message from someone without the key is rejected */
    msg[1] = 0x03;
    rc = pqc_session_open(&s, msg, msg_len, NULL, 0, back, sizeof back, &msg_len);
    printf("forged down message: %s\n", pqc_strerror(rc));
    printf("sizeof(pqc_session) = %u bytes\n", (unsigned)sizeof(pqc_session));
    pqc_session_wipe(&s);
    return 0;
}
