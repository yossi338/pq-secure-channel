/*
 * Known-answer test runner. Reads a line-based vector file (made by harness/kat_export.py from the
 * pq-secure-channel JSON KATs) and checks the device code against it. Builds for the host (gcc) and for
 * Cortex-M under QEMU (newlib + semihosting: the file is read from the host through semihosting).
 *
 * File format, one record per block:
 *   T <kind>          kind = mlkem_keygen | xwing | session
 *   <field> <hex>     ('-' = empty)
 *   M <up|down> <counter> <aad hex|-> <payload hex|-> <message hex>     (session only)
 *   E                 end of record: run the check
 *
 * Output: one "PASS"/"FAIL" line per check and a final "RESULT pass=N fail=M". Exit code 0 iff all pass.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqs.h"
#include "mlkem_native.h"

#define MAXF 12
#define MAXB 5000
#define MAXM 12
#define MAXMB 600

static char line[12000];
static struct { char name[24]; uint8_t v[MAXB]; size_t n; } F[MAXF];
static int nf;
static struct { int up; unsigned long long ctr; uint8_t aad[MAXMB], pl[MAXMB], msg[MAXMB]; size_t na, np, nm; } M[MAXM];
static int nm;
static int npass, nfail;

static int hexval(char c) {
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}
static size_t unhex(uint8_t *out, size_t cap, const char *s) {
    size_t n = 0;
    if (s[0] == '-') return 0;
    while (hexval(s[0]) >= 0 && hexval(s[1]) >= 0 && n < cap) { out[n++] = (uint8_t)(hexval(s[0]) << 4 | hexval(s[1])); s += 2; }
    return n;
}
static const uint8_t *get(const char *name, size_t *n) {
    for (int i = 0; i < nf; i++) if (!strcmp(F[i].name, name)) { if (n) *n = F[i].n; return F[i].v; }
    printf("missing field %s\n", name);
    return NULL;
}
static void check(int ok, const char *what, const char *id) {
    printf("%s  %-34s %s\n", ok ? "PASS" : "FAIL", what, id);
    if (ok) npass++; else nfail++;
}

static uint8_t buf1[MAXB], buf2[MAXB];

static void run_mlkem_keygen(const char *id) {
    uint8_t coins[64];
    size_t n;
    memcpy(coins, get("d", &n), 32);
    memcpy(coins + 32, get("z", &n), 32);
    int r = mlkem_keypair_derand(buf1, buf2, coins);
    const uint8_t *ek = get("ek", &n);
    check(r == 0 && n == 1184 && !memcmp(buf1, ek, 1184), "ML-KEM-768 KeyGen (NIST ACVP)", id);
}

static void run_xwing(const char *id) {
    size_t n = 0;
    uint8_t ss[32];
    const uint8_t *sk = get("sk", &n), *pk = get("pk", &n), *ct = get("ct", &n), *ess = get("ss", &n);
    int r = xwing_public_key(buf1, sk);
    check(r == 0 && !memcmp(buf1, pk, PQS_XWING_PK_LEN), "X-Wing keygen (draft vector)", id);
    r = xwing_encaps_derand(buf2, ss, pk, get("eseed", &n));
    check(r == 0 && !memcmp(buf2, ct, PQS_XWING_CT_LEN) && !memcmp(ss, ess, 32), "X-Wing encaps_derand", id);
    memset(ss, 0, 32);
    r = xwing_decaps(ss, ct, sk);
    check(r == 0 && !memcmp(ss, ess, 32), "X-Wing decaps", id);
}

static void run_session(const char *id) {
    size_t n = 0, hl = 0, psk_n = 0;
    const uint8_t *hello = get("hello", &hl), *sk = get("server_sk", &n), *psk = get("psk", &psk_n);
    const uint8_t *eup = get("k_up", &n), *edown = get("k_down", &n), *esid = get("session_id", &n);
    const uint8_t *spk = get("server_pk", &n);
    uint8_t ku[32], kd[32], sid[8], kid[4], pt[MAXMB], out[MAXMB];
    if (hl < 25 || hello[10] != PQS_SCHEME_XWING) { printf("SKIP  %-34s %s (not X-Wing)\n", "session", id); return; }
    int r = pqs_key_id(kid, spk);
    check(r == 0 && !memcmp(kid, hello + 12, 4), "session: key_id = SHA-256(pk)[:4]", id);
    r = pqs_test_server_accept(hello, hl, sk, psk_n ? psk : NULL, ku, kd, sid);
    check(r == 0 && !memcmp(ku, eup, 32) && !memcmp(kd, edown, 32) && !memcmp(sid, esid, 8),
          "session: decaps+HPKE -> keys, session id, tag", id);

    /* device role from here on: only k_up/k_down and session id */
    pqs_device d;
    memset(&d, 0, sizeof d);
    memcpy(d.sid, esid, 8);
    memcpy(d.k_up, eup, 32);
    memcpy(d.k_down, edown, 32);
    d.next_up = 1;
    int ok = 1;
    for (int i = 0; i < nm; i++) {
        size_t plen;
        if (M[i].up) {
            d.next_up = M[i].ctr;
            r = pqs_seal(&d, out, sizeof out, &plen, M[i].pl, M[i].np, M[i].aad, M[i].na);
            ok &= r == 0 && plen == M[i].nm && !memcmp(out, M[i].msg, plen);
            /* and the server would open it: */
            r = pqs_msg_open_raw(eup, 0x02, d.sid, pt, M[i].msg, M[i].nm, M[i].aad, M[i].na);
            ok &= r == 0 && !memcmp(pt, M[i].pl, M[i].np);
        } else {
            r = pqs_open(&d, pt, sizeof pt, &plen, M[i].msg, M[i].nm, M[i].aad, M[i].na);
            ok &= r == 0 && plen == M[i].np && !memcmp(pt, M[i].pl, plen);
            /* replay must be refused */
            ok &= pqs_open(&d, pt, sizeof pt, &plen, M[i].msg, M[i].nm, M[i].aad, M[i].na) == PQS_ERR_REPLAY;
            r = pqs_msg_seal_raw(edown, 0x03, d.sid, M[i].ctr, out, M[i].pl, M[i].np, M[i].aad, M[i].na);
            ok &= r == 0 && !memcmp(out, M[i].msg, M[i].nm);
        }
    }
    char what[48];
    snprintf(what, sizeof what, "session: %d messages open+reseal", nm);
    check(ok, what, id);
    /* tamper: flip one ciphertext bit of the first down message */
    for (int i = 0; i < nm; i++)
        if (!M[i].up) {
            pqs_device d2 = d;
            d2.down_any = 0; d2.down_bits = 0; d2.down_top = 0;
            memcpy(out, M[i].msg, M[i].nm);
            out[M[i].nm - 1] ^= 1;
            size_t plen;
            check(pqs_open(&d2, pt, sizeof pt, &plen, out, M[i].nm, M[i].aad, M[i].na) == PQS_ERR_AUTH,
                  "session: tampered message rejected", id);
            break;
        }
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "kat.txt";
    FILE *f = fopen(path, "r");
    if (!f) { printf("cannot open %s\n", path); return 2; }
    char kind[24] = "", id[64] = "";
    while (fgets(line, sizeof line, f)) {
        char *sp = strchr(line, ' ');
        if (line[0] == 'T' && line[1] == ' ') {
            sscanf(line + 2, "%23s %63[^\n]", kind, id);
            nf = 0; nm = 0;
        } else if (line[0] == 'E' && (line[1] == '\n' || line[1] == '\r' || line[1] == 0)) {
            if (!strcmp(kind, "mlkem_keygen")) run_mlkem_keygen(id);
            else if (!strcmp(kind, "xwing")) run_xwing(id);
            else if (!strcmp(kind, "session")) run_session(id);
        } else if (line[0] == 'M' && line[1] == ' ' && nm < MAXM) {
            char dir[8];
            unsigned long long ctr;
            static char a[2 * MAXMB + 2], p[2 * MAXMB + 2], m[2 * MAXMB + 2];
            if (sscanf(line + 2, "%7s %llu %1201s %1201s %1201s", dir, &ctr, a, p, m) == 5) {
                M[nm].up = !strcmp(dir, "up"); M[nm].ctr = ctr;
                M[nm].na = unhex(M[nm].aad, MAXMB, a); M[nm].np = unhex(M[nm].pl, MAXMB, p);
                M[nm].nm = unhex(M[nm].msg, MAXMB, m);
                nm++;
            }
        } else if (sp && nf < MAXF) {
            *sp = 0;
            snprintf(F[nf].name, sizeof F[nf].name, "%.23s", line);
            F[nf].n = unhex(F[nf].v, MAXB, sp + 1);
            nf++;
        }
    }
    fclose(f);
    printf("RESULT pass=%d fail=%d\n", npass, nfail);
    return nfail || !npass ? 1 : 0;
}
