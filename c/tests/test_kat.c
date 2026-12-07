/*
 * Known-answer tests for pqchannel-c, from the repository's tests/kat/ JSON files
 * (converted to build/kat_vectors.h by gen_kat_header.py):
 *   - X-Wing draft vectors: keygen (test helper), encapsulation with the vector's eseed, decap
 *   - RFC 9180 DHKEM(X25519)/HKDF-SHA256 vectors (mode_base + mode_psk; AES-128-GCM,
 *     AES-256-GCM, export-only): DeriveKeyPair, Encap, KeySchedule, Seal, Export
 *   - NIST ACVP ML-KEM encapsulation-key check (via pqc_session_connect) and keyGen
 *   - pqchannel session v1 vectors: re-derive k_up / k_down from hello + server_sk, verify the
 *     hello tag, seal every up message byte-exact, open every down message, replay / tamper checks
 *   - device hello vectors (c/tests/kat/device_hello_v1.json, if present): pqc_session_connect
 *     with a fixed RNG reproduces the hello byte-exact (these are cross-checked by the Python
 *     SessionServer in c/tests/test_interop.py)
 */
#include "pqc_internal.h"
#include "test_util.h"
#include "kat_vectors.h"

static const uint8_t BASE9[32] = { 9 };

/* ---- server-side decapsulation, test only ------------------------------------------------- */
static int xwing_keygen(const uint8_t seed[32], uint8_t pk[1216], uint8_t sk_m[2400], uint8_t sk_x[32])
{
    uint8_t e[96];

    pqc_shake256(e, 96, seed, 32);
    if (pqc_mlkem768_keypair_derand(pk, sk_m, e) != 0)
        return -1;
    memcpy(sk_x, e + 64, 32);
    pqc_port_x25519(pk + 1184, sk_x, BASE9);
    return 0;
}

static int server_decap(int scheme, const uint8_t *sk, size_t sk_len, const uint8_t *enc, uint8_t ss[32])
{
    static const uint8_t label[6] = { 0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c };
    static uint8_t pk[1568], skm[3168];
    uint8_t skx[32], buf[134];

    switch (scheme) {
    case PQC_KEM_XWING:
        if (sk_len != 32 || xwing_keygen(sk, pk, skm, skx) != 0)
            return -1;
        if (pqc_mlkem768_dec(buf, enc, skm) != 0)
            return -1;
        pqc_port_x25519(buf + 32, skx, enc + 1088);
        memcpy(buf + 64, enc + 1088, 32);
        memcpy(buf + 96, pk + 1184, 32);
        memcpy(buf + 128, label, 6);
        pqc_sha3_256(ss, buf, sizeof buf);
        return 0;
    case PQC_KEM_MLKEM768:
        if (sk_len != 64 || pqc_mlkem768_keypair_derand(pk, skm, sk) != 0)
            return -1;
        return pqc_mlkem768_dec(ss, enc, skm);
    case PQC_KEM_MLKEM1024:
        if (sk_len != 64 || pqc_mlkem1024_keypair_derand(pk, skm, sk) != 0)
            return -1;
        return pqc_mlkem1024_dec(ss, enc, skm);
    case PQC_KEM_X25519: {
        /* DHKEM decap: dh = X25519(skR, enc); ss = ExtractAndExpand(dh, enc || pkR) */
        static const uint8_t kem_sid[5] = { 'K', 'E', 'M', 0x00, 0x20 };
        uint8_t dh[32], pkr[32], prk[32];
        pqc_slice s_dh = { dh, 32 }, ctx[2];
        if (sk_len != 32)
            return -1;
        pqc_port_x25519(dh, sk, enc);
        pqc_port_x25519(pkr, sk, BASE9);
        ctx[0].p = enc; ctx[0].n = 32;
        ctx[1].p = pkr; ctx[1].n = 32;
        pqc_labeled_extract(prk, NULL, 0, kem_sid, 5, PQC_LABEL("eae_prk"), &s_dh, 1);
        pqc_labeled_expand(ss, 32, prk, kem_sid, 5, PQC_LABEL("shared_secret"), ctx, 2);
        return 0;
    }
    default:
        return -1;
    }
}

/* ---- X-Wing ------------------------------------------------------------------------------- */
static void test_xwing(void)
{
    size_t i, n;
    const pqc_kem_info *kem = pqc_kem_lookup(PQC_KEM_XWING);

    for (i = 0; i < sizeof KAT_XWING / sizeof KAT_XWING[0]; i++) {
        uint8_t *seed = unhex(KAT_XWING[i].seed, &n), *eseed = unhex(KAT_XWING[i].eseed, NULL);
        uint8_t *ss = unhex(KAT_XWING[i].ss, NULL), *pk = unhex(KAT_XWING[i].pk, NULL);
        uint8_t *ct = unhex(KAT_XWING[i].ct, NULL);
        static uint8_t mypk[1216], skm[2400], enc[1120];
        uint8_t skx[32], myss[32];

        CHECK(xwing_keygen(seed, mypk, skm, skx) == 0);
        CHECK_MEM(mypk, pk, 1216);
        CHECK_RC(pqc_kem_encap_derand(kem, enc, myss, pk, eseed), PQC_OK);
        CHECK_MEM(enc, ct, 1120);
        CHECK_MEM(myss, ss, 32);
        memset(myss, 0, 32);
        CHECK(server_decap(PQC_KEM_XWING, seed, 32, ct, myss) == 0);
        CHECK_MEM(myss, ss, 32);
        free(seed); free(eseed); free(ss); free(pk); free(ct);
    }
    printf("  x-wing: %d vectors\n", (int)(sizeof KAT_XWING / sizeof KAT_XWING[0]));
}

/* ---- RFC 9180 ----------------------------------------------------------------------------- */
static void test_hpke(void)
{
    size_t i, j;
    const pqc_kem_info *kem = pqc_kem_lookup(PQC_KEM_X25519);

    for (i = 0; i < sizeof KAT_HPKE / sizeof KAT_HPKE[0]; i++) {
        const kat_hpke *v = &KAT_HPKE[i];
        size_t info_len, psk_len, psk_id_len, key_len;
        uint8_t *info = unhex(v->info, &info_len), *ikm = unhex(v->ikmE, NULL), *skem = unhex(v->skEm, NULL);
        uint8_t *pkem = unhex(v->pkEm, NULL), *pkr = unhex(v->pkRm, NULL), *enc = unhex(v->enc, NULL);
        uint8_t *ss = unhex(v->ss, NULL), *psk = unhex(v->psk, &psk_len), *psk_id = unhex(v->psk_id, &psk_id_len);
        uint8_t *key = unhex(v->key, &key_len), *bn = unhex(v->base_nonce, NULL);
        uint8_t *es = unhex(v->exporter_secret, NULL), *skr = unhex(v->skRm, NULL);
        uint8_t sk[32], pk[32], myenc[32], myss[32], out[64];
        pqc_slice is = { info, info_len };
        pqc_hpke_ctx ctx;

        pqc_dhkem_x25519_derive_keypair(sk, pk, ikm);
        CHECK_MEM(sk, skem, 32);
        CHECK_MEM(pk, pkem, 32);
        CHECK_RC(pqc_kem_encap_derand(kem, myenc, myss, pkr, ikm), PQC_OK);
        CHECK_MEM(myenc, enc, 32);
        CHECK_MEM(myss, ss, 32);
        CHECK(server_decap(PQC_KEM_X25519, skr, 32, enc, out) == 0);
        CHECK_MEM(out, ss, 32);
        CHECK(v->mode == (psk_len ? 1 : 0));
        pqc_hpke_key_schedule(&ctx, 0x0020, (uint16_t)v->aead_id, ss, &is, 1, psk, psk_len, psk_id, psk_id_len);
        CHECK(ctx.key_len == key_len);
        CHECK_MEM(ctx.key, key, key_len);
        if (key_len)
            CHECK_MEM(ctx.base_nonce, bn, 12);
        CHECK_MEM(ctx.exporter_secret, es, 32);
        for (j = 0; j < (size_t)v->n_enc; j++) {
            const kat_hpke_enc *e = &KAT_HPKE_ENC[v->first_enc + j];
            size_t aad_len, pt_len, ct_len;
            uint8_t *aad = unhex(e->aad, &aad_len), *pt = unhex(e->pt, &pt_len), *ct = unhex(e->ct, &ct_len);
            uint8_t *nonce = unhex(e->nonce, NULL), buf[256];
            size_t k;
            /* nonce = base_nonce XOR I2OSP(seq, 12) */
            for (k = 0; k < 12; k++)
                CHECK(nonce[k] == (uint8_t)(bn[k] ^ (k == 11 ? j : 0)));
            CHECK(pt_len + 16 == ct_len && ct_len <= sizeof buf);
            memcpy(buf, pt, pt_len);
            CHECK_RC(pqc_port_aes_gcm(1, ctx.key, ctx.key_len, nonce, aad, aad_len, NULL, 0, buf, pt_len, buf + pt_len), 0);
            CHECK_MEM(buf, ct, ct_len);
            CHECK_RC(pqc_port_aes_gcm(0, ctx.key, ctx.key_len, nonce, aad, aad_len, NULL, 0, buf, pt_len, buf + pt_len), 0);
            CHECK_MEM(buf, pt, pt_len);
            buf[pt_len] ^= 1;   /* tag */
            CHECK_RC(pqc_port_aes_gcm(0, ctx.key, ctx.key_len, nonce, aad, aad_len, NULL, 0, buf, pt_len, buf + pt_len), -1);
            free(aad); free(pt); free(ct); free(nonce);
        }
        for (j = 0; j < (size_t)v->n_exp; j++) {
            const kat_hpke_exp *x = &KAT_HPKE_EXP[v->first_exp + j];
            size_t cl;
            uint8_t *c = unhex(x->ctx, &cl), *val = unhex(x->value, NULL);
            pqc_hpke_export(&ctx, c, cl, out, (size_t)x->L);
            CHECK_MEM(out, val, (size_t)x->L);
            free(c); free(val);
        }
        if (v->aead_id == 2) {   /* the full sender path: SetupBaseS / SetupPSKS with the RNG */
            fixed_rng r = { NULL, 32, 0, 0 };
            pqc_hpke_ctx c2;
            r.data = ikm;
            CHECK_RC(pqc_hpke_setup_sender(&c2, kem, pkr, myenc, &is, 1, psk_len ? psk : NULL, psk_len,
                                           psk_len ? psk_id : NULL, psk_id_len, fixed_rng_fn, &r), PQC_OK);
            CHECK_MEM(myenc, enc, 32);
            CHECK_MEM(c2.exporter_secret, es, 32);
            CHECK_MEM(c2.key, key, 32);
        }
        free(info); free(ikm); free(skem); free(pkem); free(pkr); free(enc); free(ss); free(psk);
        free(psk_id); free(key); free(bn); free(es); free(skr);
    }
    printf("  rfc9180: %d vectors\n", (int)(sizeof KAT_HPKE / sizeof KAT_HPKE[0]));
}

/* ---- ML-KEM ACVP --------------------------------------------------------------------------- */
static void test_mlkem(void)
{
    size_t i, n;
    static uint8_t key[5 + 1568], hello[PQC_HELLO_MAX_LEN], pk[1568], sk[3168];

    for (i = 0; i < sizeof KAT_EKCHECK / sizeof KAT_EKCHECK[0]; i++) {
        uint8_t *ek = unhex(KAT_EKCHECK[i].ek, &n);
        pqc_session s;
        size_t hl;
        memcpy(key, "PQ\x01\x01", 4);
        key[4] = KAT_EKCHECK[i].level == 768 ? PQC_KEM_MLKEM768 : PQC_KEM_MLKEM1024;
        memcpy(key + 5, ek, n);
        CHECK_RC(pqc_session_connect(&s, key, 5 + n, NULL, 0, NULL, 0, 0, test_prng_fn, NULL,
                                     hello, sizeof hello, &hl), KAT_EKCHECK[i].valid ? PQC_OK : PQC_ERR_KEY);
        CHECK(KAT_EKCHECK[i].valid ? pqc_session_id(&s) != NULL : pqc_session_id(&s) == NULL);
        free(ek);
    }
    for (i = 0; i < sizeof KAT_KEYGEN / sizeof KAT_KEYGEN[0]; i++) {
        uint8_t seed[64], *d = unhex(KAT_KEYGEN[i].d, NULL), *z = unhex(KAT_KEYGEN[i].z, NULL);
        uint8_t *ek = unhex(KAT_KEYGEN[i].ek, &n);
        memcpy(seed, d, 32);
        memcpy(seed + 32, z, 32);
        if (KAT_KEYGEN[i].level == 768)
            CHECK(pqc_mlkem768_keypair_derand(pk, sk, seed) == 0);
        else
            CHECK(pqc_mlkem1024_keypair_derand(pk, sk, seed) == 0);
        CHECK(n == (KAT_KEYGEN[i].level == 768 ? 1184u : 1568u));
        CHECK_MEM(pk, ek, n);
        free(d); free(z); free(ek);
    }
    printf("  ml-kem acvp: %d ek checks, %d keygen\n", (int)(sizeof KAT_EKCHECK / sizeof KAT_EKCHECK[0]),
           (int)(sizeof KAT_KEYGEN / sizeof KAT_KEYGEN[0]));
}

/* ---- pqchannel session v1 ----------------------------------------------------------------- */
static void test_session_vectors(void)
{
    size_t i, j;

    for (i = 0; i < sizeof KAT_SESSIONS / sizeof KAT_SESSIONS[0]; i++) {
        const kat_session *v = &KAT_SESSIONS[i];
        size_t hello_len, sk_len, id_len, psk_len, pk_len, info_len, enc_len, enc_start, enc_end;
        uint8_t *hello = unhex(v->hello, &hello_len), *sk = unhex(v->server_sk, &sk_len);
        uint8_t *pk = unhex(v->server_pk, &pk_len), *id = unhex(v->device_id, &id_len);
        uint8_t *psk = unhex(v->psk, &psk_len), *sid = unhex(v->session_id, NULL);
        uint8_t *kup = unhex(v->k_up, NULL), *kdown = unhex(v->k_down, NULL);
        uint8_t *info = unhex(KAT_INFO_PREFIX, &info_len);
        size_t eul, edl;
        uint8_t *exp_up = unhex(KAT_EXPORT_UP, &eul), *exp_down = unhex(KAT_EXPORT_DOWN, &edl);
        size_t esl;
        uint8_t *exp_sid = unhex(KAT_EXPORT_SID, &esl), k3[8];
        uint8_t *hnonce = unhex(v->hello_nonce, NULL), *kid = unhex(v->key_id, NULL);
        uint8_t ss[32], k1[32], k2[32], tag[16], nonce[12] = { 0 };
        uint8_t scheme = 0;
        pqc_slice is[2];
        pqc_hpke_ctx ctx;
        pqc_session s;
        const pqc_kem_info *kem;
        uint64_t next_up = 1;

        /* the public key parses and gives the scheme of the hello */
        CHECK_RC(pqc_server_key_info(pk, pk_len, &scheme, &enc_len), PQC_OK);
        CHECK(scheme == v->scheme);
        kem = pqc_kem_lookup(scheme);
        CHECK(kem != NULL);
        if (kem == NULL)
            continue;
        /* a signed hello carries the signature after the tag; the device side never produces one */
        CHECK(v->is_signed ? hello_len > pqc_hello_len(pk, pk_len, id_len) : hello_len == pqc_hello_len(pk, pk_len, id_len));
        CHECK(hello[0] == 1 && hello[1] == 1 && hello[10] == v->scheme && hello[11] == v->psk_auth);
        /* 0x01 | 0x01 | nonce(8) | scheme | auth | key_id(4) | t(8) | id_len | device_id | enc | tag */
        CHECK_MEM(hello + 2, hnonce, 8);
        {
            pqc_sha256_ctx sha;
            uint8_t dg[32];
            pqc_port_sha256_init(&sha);
            pqc_port_sha256_update(&sha, pk, pk_len);
            pqc_port_sha256_final(&sha, dg);
            CHECK_MEM(hello + 12, dg, 4);
            CHECK_MEM(hello + 12, kid, 4);
        }
        CHECK(hello[24] == id_len);
        CHECK_MEM(hello + 25, id, id_len);
        CHECK(((uint64_t)hello[16] << 56 | (uint64_t)hello[17] << 48 | (uint64_t)hello[18] << 40 |
               (uint64_t)hello[19] << 32 | (uint64_t)hello[20] << 24 | (uint64_t)hello[21] << 16 |
               (uint64_t)hello[22] << 8 | hello[23]) == v->timestamp);
        enc_start = 25 + id_len;
        enc_end = enc_start + kem->enc_len;

        CHECK(sk[3] == 0x02 && sk[4] == v->scheme);
        CHECK(server_decap(v->scheme, sk + 5, sk_len - 5, hello + enc_start, ss) == 0);
        is[0].p = info; is[0].n = info_len;
        is[1].p = hello; is[1].n = enc_start;
        pqc_hpke_key_schedule(&ctx, kem->hpke_id, 2, ss, is, 2, psk_len ? psk : NULL, psk_len,
                              psk_len ? id : NULL, psk_len ? id_len : 0);
        pqc_hpke_export(&ctx, exp_up, eul, k1, 32);
        pqc_hpke_export(&ctx, exp_down, edl, k2, 32);
        CHECK_MEM(k1, kup, 32);
        CHECK_MEM(k2, kdown, 32);
        pqc_hpke_export(&ctx, exp_sid, esl, k3, 8);   /* derived session id */
        CHECK_MEM(k3, sid, 8);
        CHECK_RC(pqc_port_aes_gcm(1, kup, 32, nonce, hello, enc_end, NULL, 0, NULL, 0, tag), 0);
        CHECK_MEM(tag, hello + enc_end, 16);

        pqc_session_init_keys(&s, sid, kup, kdown);
        for (j = 0; j < (size_t)v->n_msg; j++) {
            const kat_msg *m = &KAT_MSGS[v->first_msg + j];
            size_t aad_len, pl_len, msg_len, out_len;
            uint8_t *aad = unhex(m->aad, &aad_len), *pl = unhex(m->payload, &pl_len), *msg = unhex(m->message, &msg_len);
            uint8_t *out = (uint8_t *)malloc(msg_len + 64);
            if (m->up) {
                CHECK(m->counter == next_up);
                next_up++;
                CHECK_RC(pqc_session_seal(&s, pl, pl_len, aad, aad_len, out, msg_len + 64, &out_len), PQC_OK);
                CHECK(out_len == msg_len);
                CHECK_MEM(out, msg, msg_len);
            } else {
                pqc_session copy = s;
                /* tampered (last byte of the tag) -> AUTH, state unchanged */
                msg[msg_len - 1] ^= 0x80;
                CHECK_RC(pqc_session_open(&copy, msg, msg_len, aad, aad_len, out, msg_len, &out_len), PQC_ERR_AUTH);
                msg[msg_len - 1] ^= 0x80;
                CHECK(memcmp(&copy, &s, sizeof s) == 0);
                /* wrong aad -> AUTH */
                CHECK_RC(pqc_session_open(&copy, msg, msg_len, (const uint8_t *)"x/y", 3, out, msg_len, &out_len),
                         aad_len == 3 && memcmp(aad, "x/y", 3) == 0 ? PQC_OK : PQC_ERR_AUTH);
                CHECK_RC(pqc_session_open(&s, msg, msg_len, aad, aad_len, out, msg_len, &out_len), PQC_OK);
                CHECK(out_len == pl_len);
                CHECK_MEM(out, pl, pl_len);
                CHECK_RC(pqc_session_open(&s, msg, msg_len, aad, aad_len, out, msg_len, &out_len), PQC_ERR_REPLAY);
            }
            free(aad); free(pl); free(msg); free(out);
        }
        pqc_session_wipe(&s);
        CHECK(pqc_session_id(&s) == NULL);
        free(hello); free(sk); free(pk); free(id); free(psk); free(sid); free(kup); free(kdown); free(info);
        free(exp_up); free(exp_down); free(exp_sid); free(hnonce); free(kid);
    }
    printf("  session v1: %d vectors\n", (int)(sizeof KAT_SESSIONS / sizeof KAT_SESSIONS[0]));
}

/* ---- device hello vectors (generated by this library, cross-checked by Python) --------------- */
static void test_device_vectors(void)
{
#ifdef KAT_HAVE_DEVICE
    size_t i;

    for (i = 0; i < sizeof KAT_DEVICE / sizeof KAT_DEVICE[0]; i++) {
        const kat_device *v = &KAT_DEVICE[i];
        size_t pk_len, id_len, psk_len, rnd_len, hello_len, hl, j;
        uint8_t *pk = unhex(v->server_pk, &pk_len), *id = unhex(v->device_id, &id_len);
        uint8_t *psk = unhex(v->psk, &psk_len), *rnd = unhex(v->rng, &rnd_len), *hello = unhex(v->hello, &hello_len);
        static uint8_t out[PQC_HELLO_MAX_LEN];
        fixed_rng r = { NULL, 0, 0, 0 };
        pqc_session s;

        r.data = rnd;
        r.len = rnd_len;
        CHECK_RC(pqc_session_connect(&s, pk, pk_len, id, id_len, psk_len ? psk : NULL, psk_len, v->timestamp,
                                     fixed_rng_fn, &r, out, sizeof out, &hl), PQC_OK);
        CHECK(r.pos == rnd_len);
        CHECK(hl == hello_len);
        CHECK_MEM(out, hello, hello_len);
        {
            uint8_t *dsid = unhex(v->session_id, NULL);
            CHECK(pqc_session_id(&s) != NULL);
            if (pqc_session_id(&s) != NULL)
                CHECK_MEM(pqc_session_id(&s), dsid, 8);
            free(dsid);
        }
        for (j = 0; j < (size_t)v->n_msg; j++) {
            const kat_msg *m = &KAT_DEVICE_MSGS[v->first_msg + j];
            size_t aad_len, pl_len, msg_len, out_len;
            uint8_t *aad = unhex(m->aad, &aad_len), *pl = unhex(m->payload, &pl_len), *msg = unhex(m->message, &msg_len);
            uint8_t *buf = (uint8_t *)malloc(msg_len + 1);
            if (m->up) {
                CHECK_RC(pqc_session_seal(&s, pl, pl_len, aad, aad_len, buf, msg_len, &out_len), PQC_OK);
                CHECK(out_len == msg_len);
                CHECK_MEM(buf, msg, msg_len);
            } else {
                CHECK_RC(pqc_session_open(&s, msg, msg_len, aad, aad_len, buf, msg_len, &out_len), PQC_OK);
                CHECK(out_len == pl_len);
                CHECK_MEM(buf, pl, pl_len);
            }
            free(aad); free(pl); free(msg); free(buf);
        }
        free(pk); free(id); free(psk); free(rnd); free(hello);
    }
    printf("  device hello: %d vectors\n", (int)(sizeof KAT_DEVICE / sizeof KAT_DEVICE[0]));
#else
    printf("  device hello: no vectors file\n");
#endif
}

int main(void)
{
    test_xwing();
    test_hpke();
    test_mlkem();
    test_session_vectors();
    test_device_vectors();
    return test_report("test_kat");
}
