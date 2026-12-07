/* Size probe: the code a real device links (pqs_connect + pqs_seal + pqs_open), without stdio or the
 * test-only server path. Inputs come from volatile memory so nothing is optimised away. */
#include "pqs.h"
static volatile uint8_t server_pk[PQS_XWING_PK_LEN], rnd[PQS_RAND_LEN], psk[32], rx[64];
static uint8_t hello[1200], buf[128], pt[64];
static pqs_device dev;
int main(void) {
    size_t n;
    static const uint8_t id[] = "meter-0042";
    int r = pqs_connect(&dev, hello, sizeof hello, &n, (const uint8_t *)server_pk, id, 10, (const uint8_t *)psk,
                        0, (const uint8_t *)rnd);
    r |= pqs_seal(&dev, buf, sizeof buf, &n, (const uint8_t *)"12.7", 4, id, 10);
    r |= pqs_open(&dev, pt, sizeof pt, &n, (const uint8_t *)rx, sizeof rx, id, 10);
    return r;
}
