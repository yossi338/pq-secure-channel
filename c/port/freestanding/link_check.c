/*
 * Bare-metal link check / footprint probe for `make -C c cortex-m-link`: a fake firmware that
 * connects (X-Wing + PSK), seals and opens one message. Not a real application: the RNG is a
 * placeholder and must be a hardware TRNG on a device.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "pqchannel.h"

extern const uint8_t server_pk[5 + 1216];   /* provisioned key (provided at link time in a real build) */
const uint8_t server_pk[5 + 1216] = { 'P', 'Q', 1, 1, PQC_KEM_XWING };
static const uint8_t psk[32] = { 1 };
static uint8_t hello[PQC_HELLO_LEN(PQC_ENC_LEN_XWING, 10)];
static uint8_t msg[64], back[64];
static pqc_session session;
volatile int result;

static int trng(void *ctx, uint8_t *out, size_t len)
{
    volatile uint32_t *const RNG_DR = (volatile uint32_t *)0x50060808u;  /* e.g. STM32 RNG data register */
    size_t i;

    (void)ctx;
    for (i = 0; i < len; i++)
        out[i] = (uint8_t)*RNG_DR;
    return 0;
}

void firmware_main(void)
{
    size_t n, m;
    int rc = pqc_session_connect(&session, server_pk, sizeof server_pk, (const uint8_t *)"meter-0042", 10,
                                 psk, sizeof psk, 0, trng, NULL, hello, sizeof hello, &n);
    if (rc == PQC_OK)
        rc = pqc_session_seal(&session, (const uint8_t *)"{\"kwh\":1}", 9, NULL, 0, msg, sizeof msg, &m);
    if (rc == PQC_OK)
        rc = pqc_session_open(&session, msg, m, NULL, 0, back, sizeof back, &n);
    pqc_session_wipe(&session);
    result = rc;
}
