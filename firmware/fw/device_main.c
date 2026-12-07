/*
 * Emulated smart meter: runs the pqchannel session device side on a Cortex-M4 (QEMU mps2-an386) and talks
 * to the outside world over UART0 with a tiny line protocol (as a device behind a serial modem / gateway):
 *
 *   host -> device   PK <hex>  ID <hex>  PSK <hex>  T <unix>   provisioning (factory data; on a real device: flash/OTP)
 *                    RND <hex>                                 72 bytes of entropy (QEMU has no TRNG; a real MCU uses its TRNG)
 *                    GO
 *   device -> host   HELLO <hex>                               publish on dev/<id>/hello
 *                    UP <hex>                                  publish on dev/<id>/up (encrypted reading)
 *   host -> device   DOWN <hex>                                a message received on dev/<id>/down
 *   device -> host   LOG <text>                                status, shown by the bridge
 *                    BYE
 * Logs also go to the QEMU console through semihosting.
 */
#include <stdio.h>
#include <string.h>

#include "pqs.h"

void uart_init(void);
void uart_puts(const char *s);
size_t uart_getline(char *buf, size_t cap);
unsigned stack_high_water(void);

static char line[3200];
static uint8_t server_pk[PQS_XWING_PK_LEN], psk[32], rnd[PQS_RAND_LEN], dev_id[64];
static uint8_t hello[1400], buf[600], pt[600];
static size_t id_len;
static unsigned long long t;
static pqs_device dev;

static int hv(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; }
static size_t unhex(uint8_t *o, size_t cap, const char *s) {
    size_t n = 0;
    while (hv(s[0]) >= 0 && hv(s[1]) >= 0 && n < cap) { o[n++] = (uint8_t)(hv(s[0]) << 4 | hv(s[1])); s += 2; }
    return n;
}
static void send_hex(const char *tag, const uint8_t *p, size_t n) {
    static const char H[] = "0123456789abcdef";
    char two[3] = {0, 0, 0};
    uart_puts(tag); uart_puts(" ");
    for (size_t i = 0; i < n; i++) { two[0] = H[p[i] >> 4]; two[1] = H[p[i] & 15]; uart_puts(two); }
    uart_puts("\n");
}
static void logf_(const char *s) { printf("[device] %s\n", s); uart_puts("LOG "); uart_puts(s); uart_puts("\n"); }

int main(void) {
    char msg[160], topic_up[96], topic_down[96];
    size_t n;
    uart_init();
    printf("[device] Cortex-M4 (QEMU mps2-an386) up, waiting for provisioning on UART0\n");
    for (;;) {
        uart_getline(line, sizeof line);
        if (!strncmp(line, "PK ", 3)) unhex(server_pk, sizeof server_pk, line + 3);
        else if (!strncmp(line, "ID ", 3)) id_len = unhex(dev_id, sizeof dev_id - 1, line + 3);
        else if (!strncmp(line, "PSK ", 4)) unhex(psk, sizeof psk, line + 4);
        else if (!strncmp(line, "T ", 2)) sscanf(line + 2, "%llu", &t);
        else if (!strncmp(line, "RND ", 4)) unhex(rnd, sizeof rnd, line + 4);
        else if (!strcmp(line, "GO")) break;
    }
    snprintf(topic_up, sizeof topic_up, "dev/%.*s/up", (int)id_len, dev_id);
    snprintf(topic_down, sizeof topic_down, "dev/%.*s/down", (int)id_len, dev_id);

    int r = pqs_connect(&dev, hello, sizeof hello, &n, server_pk, dev_id, id_len, psk, t, rnd);
    if (r) { logf_("pqs_connect failed"); uart_puts("BYE\n"); return 1; }
    snprintf(msg, sizeof msg, "hello built: %u bytes (X-Wing + HPKE mode_psk)", (unsigned)n);
    logf_(msg);
    send_hex("HELLO", hello, n);

    for (int i = 0; i < 3; i++) {
        char reading[64];
        int len = snprintf(reading, sizeof reading, "{\"kwh\":%d.%d,\"seq\":%d}", 12 + i, 7, i);
        r = pqs_seal(&dev, buf, sizeof buf, &n, (const uint8_t *)reading, (size_t)len, (const uint8_t *)topic_up,
                     strlen(topic_up));
        if (r) { logf_("seal failed"); break; }
        send_hex("UP", buf, n);
    }
    /* wait for commands: expect one real command and one replayed copy of it */
    for (int k = 0; k < 2; k++) {
        size_t ln;
        do ln = uart_getline(line, sizeof line); while (strncmp(line, "DOWN ", 5));
        ln = unhex(buf, sizeof buf, line + 5);
        r = pqs_open(&dev, pt, sizeof pt - 1, &n, buf, ln, (const uint8_t *)topic_down, strlen(topic_down));
        if (r == 0) {
            pt[n] = 0;
            snprintf(msg, sizeof msg, "command decrypted: %.100s", pt);
            logf_(msg);
            char ack[96];
            int al = snprintf(ack, sizeof ack, "{\"ack\":%u}", (unsigned)n);
            pqs_seal(&dev, buf, sizeof buf, &n, (const uint8_t *)ack, (size_t)al, (const uint8_t *)topic_up,
                     strlen(topic_up));
            send_hex("UP", buf, n);
        } else {
            snprintf(msg, sizeof msg, "down message rejected (%s)", r == PQS_ERR_REPLAY ? "replay" : "auth/format");
            logf_(msg);
        }
    }
    snprintf(msg, sizeof msg, "done; stack high-water %u bytes", stack_high_water());
    logf_(msg);
    uart_puts("BYE\n");
    return 0;
}
