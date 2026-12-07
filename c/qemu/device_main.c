/*
 * Emulated smart meter: the pqchannel-c device SDK (c/include/pqchannel.h) on a Cortex-M4/M3 under QEMU
 * (mps2-an386 / mps2-an385), talking to the outside world over UART0 with a tiny line protocol, as a
 * device behind a serial modem or gateway would:
 *
 *   host -> device   PK <hex>   server public key, pqchannel format (5-byte header + key)
 *                    ID <hex>   device id          PSK <hex>   per-device PSK (32 bytes)
 *                    T <unix>   time (0 = no clock)
 *                    RND <hex>  entropy pool (QEMU has no TRNG; a real MCU uses its TRNG)
 *                    GO
 *   device -> host   HELLO <hex>   publish on dev/<id>/hello
 *                    UP <hex>      publish on dev/<id>/up
 *   host -> device   DOWN <hex>    a message received on dev/<id>/down
 *   device -> host   LOG <text>, BYE
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <string.h>

#include "pqchannel.h"

void uart_init(void);
void uart_puts(const char *s);
size_t uart_getline(char *buf, size_t cap);
void stack_paint(void);
unsigned stack_high_water(void);

static char line[3600];
static uint8_t server_pk[PQC_KEY_HEADER_LEN + 1568], psk[32], pool[256], dev_id[64];
static uint8_t hello[PQC_HELLO_MAX_LEN], buf[600], pt[600];
static size_t pk_len, psk_len, id_len, pool_len, pool_pos;
static unsigned long long t;
static pqc_session sess;

/* "TRNG" for the emulator: hands out the entropy the host sent, fails closed when it runs out. */
static int pool_rng(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    if (pool_len - pool_pos < len)
        return -1;
    memcpy(out, pool + pool_pos, len);
    memset(pool + pool_pos, 0, len);
    pool_pos += len;
    return 0;
}

static int hv(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; }
static size_t unhex(uint8_t *o, size_t cap, const char *s)
{
    size_t n = 0;
    while (hv(s[0]) >= 0 && hv(s[1]) >= 0 && n < cap) { o[n++] = (uint8_t)(hv(s[0]) << 4 | hv(s[1])); s += 2; }
    return n;
}
static void send_hex(const char *tag, const uint8_t *p, size_t n)
{
    static const char H[] = "0123456789abcdef";
    char two[3] = {0, 0, 0};
    uart_puts(tag); uart_puts(" ");
    for (size_t i = 0; i < n; i++) { two[0] = H[p[i] >> 4]; two[1] = H[p[i] & 15]; uart_puts(two); }
    uart_puts("\n");
}
static void log_(const char *s) { printf("[device] %s\n", s); uart_puts("LOG "); uart_puts(s); uart_puts("\n"); }

int main(void)
{
    char msg[160], topic_up[96], topic_down[96];
    size_t n;
    unsigned stack_connect;
    int rc;

    uart_init();
    printf("[device] up, waiting for provisioning on UART0\n");
    for (;;) {
        uart_getline(line, sizeof line);
        if (!strncmp(line, "PK ", 3)) pk_len = unhex(server_pk, sizeof server_pk, line + 3);
        else if (!strncmp(line, "ID ", 3)) id_len = unhex(dev_id, sizeof dev_id, line + 3);
        else if (!strncmp(line, "PSK ", 4)) psk_len = unhex(psk, sizeof psk, line + 4);
        else if (!strncmp(line, "T ", 2)) sscanf(line + 2, "%llu", &t);
        else if (!strncmp(line, "RND ", 4)) pool_len = unhex(pool, sizeof pool, line + 4);
        else if (!strcmp(line, "GO")) break;
    }
    snprintf(topic_up, sizeof topic_up, "dev/%.*s/up", (int)id_len, dev_id);
    snprintf(topic_down, sizeof topic_down, "dev/%.*s/down", (int)id_len, dev_id);

    stack_paint();
    rc = pqc_session_connect(&sess, server_pk, pk_len, dev_id, id_len, psk, psk_len, (uint64_t)t,
                             pool_rng, NULL, hello, sizeof hello, &n);
    stack_connect = stack_high_water();
    if (rc != PQC_OK) {
        snprintf(msg, sizeof msg, "pqc_session_connect failed: %s", pqc_strerror(rc));
        log_(msg); uart_puts("BYE\n"); return 1;
    }
    snprintf(msg, sizeof msg, "hello built: %u bytes; stack high-water incl. startup %u bytes",
             (unsigned)n, stack_connect);
    log_(msg);
    send_hex("HELLO", hello, n);

    for (int i = 0; i < 3; i++) {
        char reading[64];
        int len = snprintf(reading, sizeof reading, "{\"kwh\":%d.%d,\"seq\":%d}", 12 + i, 7, i);
        rc = pqc_session_seal(&sess, (const uint8_t *)reading, (size_t)len, (const uint8_t *)topic_up,
                              strlen(topic_up), buf, sizeof buf, &n);
        if (rc != PQC_OK) { log_("seal failed"); break; }
        send_hex("UP", buf, n);
    }
    /* expect one real command and one replayed copy of it */
    for (int k = 0; k < 2; k++) {
        size_t ln;
        do ln = uart_getline(line, sizeof line); while (strncmp(line, "DOWN ", 5));
        ln = unhex(buf, sizeof buf, line + 5);
        rc = pqc_session_open(&sess, buf, ln, (const uint8_t *)topic_down, strlen(topic_down), pt,
                              sizeof pt - 1, &n);
        if (rc == PQC_OK) {
            char ack[48];
            int al;
            pt[n] = 0;
            snprintf(msg, sizeof msg, "command decrypted: %.100s", (const char *)pt);
            log_(msg);
            al = snprintf(ack, sizeof ack, "{\"ack\":%u}", (unsigned)n);
            if (pqc_session_seal(&sess, (const uint8_t *)ack, (size_t)al, (const uint8_t *)topic_up,
                                 strlen(topic_up), buf, sizeof buf, &n) == PQC_OK)
                send_hex("UP", buf, n);
        } else {
            snprintf(msg, sizeof msg, "down message rejected (%s)", pqc_strerror(rc));
            log_(msg);
        }
    }
    pqc_session_wipe(&sess);
    log_("done");
    uart_puts("BYE\n");
    return 0;
}
