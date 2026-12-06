/*
 * KEM encapsulation (sender side only) for the HPKE KEMs pqchannel uses:
 *   X-Wing          0x647A  draft-connolly-cfrg-xwing-kem (= HPKE MLKEM768-X25519)
 *   ML-KEM-768      0x0041  FIPS 203
 *   ML-KEM-1024     0x0042  FIPS 203
 *   DHKEM(X25519)   0x0020  RFC 9180 (classical only)
 * SPDX-License-Identifier: Apache-2.0
 */
#include "pqc_internal.h"

static const pqc_kem_info KEMS[] = {
    { PQC_KEM_XWING, 0x647A, 1216, PQC_ENC_LEN_XWING, 64 },
    { PQC_KEM_MLKEM768, 0x0041, 1184, PQC_ENC_LEN_MLKEM768, 32 },
#ifndef PQC_CONFIG_NO_MLKEM1024
    { PQC_KEM_MLKEM1024, 0x0042, 1568, PQC_ENC_LEN_MLKEM1024, 32 },
#endif
#ifndef PQC_CONFIG_NO_X25519_ONLY
    { PQC_KEM_X25519, 0x0020, 32, PQC_ENC_LEN_X25519, 32 },
#endif
};

const pqc_kem_info *pqc_kem_lookup(uint8_t scheme)
{
    size_t i;

    for (i = 0; i < sizeof KEMS / sizeof KEMS[0]; i++)
        if (KEMS[i].scheme == scheme)
            return &KEMS[i];
    return NULL;
}

static const uint8_t X25519_BASE[32] = { 9 };
static const uint8_t DHKEM_SUITE_ID[5] = { 'K', 'E', 'M', 0x00, 0x20 };
/* X-Wing label "\./" "/^\" */
static const uint8_t XWING_LABEL[6] = { 0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c };

/* X25519 that rejects the all-zero output (low-order point), like pyca/cryptography does. */
static int x25519_checked(uint8_t out[32], const uint8_t sk[32], const uint8_t pk[32])
{
    pqc_port_x25519(out, sk, pk);
    pqc_burn_stack(PQC_BURN_X25519);
    if (pqc_ct_is_zero(out, 32)) {
        pqc_wipe(out, 32);
        return PQC_ERR_KEY;
    }
    return PQC_OK;
}

void pqc_dhkem_x25519_derive_keypair(uint8_t sk[32], uint8_t pk[32], const uint8_t ikm[32])
{
    uint8_t prk[32];
    pqc_slice in = { ikm, 32 };

    pqc_labeled_extract(prk, NULL, 0, DHKEM_SUITE_ID, sizeof DHKEM_SUITE_ID, PQC_LABEL("dkp_prk"), &in, 1);
    pqc_labeled_expand(sk, 32, prk, DHKEM_SUITE_ID, sizeof DHKEM_SUITE_ID, PQC_LABEL("sk"), NULL, 0);
    pqc_port_x25519(pk, sk, X25519_BASE);
    pqc_burn_stack(PQC_BURN_X25519);
    pqc_wipe(prk, sizeof prk);
}

static int encap_dhkem_x25519(uint8_t enc[32], uint8_t ss[32], const uint8_t pk[32], const uint8_t ikm[32])
{
    uint8_t sk_e[32], dh[32], prk[32];
    pqc_slice s_dh, ctx[2];
    int rc;

    pqc_dhkem_x25519_derive_keypair(sk_e, enc, ikm);
    rc = x25519_checked(dh, sk_e, pk);
    if (rc == PQC_OK) {
        s_dh.p = dh;
        s_dh.n = 32;
        ctx[0].p = enc;
        ctx[0].n = 32;
        ctx[1].p = pk;
        ctx[1].n = 32;
        pqc_labeled_extract(prk, NULL, 0, DHKEM_SUITE_ID, sizeof DHKEM_SUITE_ID, PQC_LABEL("eae_prk"), &s_dh, 1);
        pqc_labeled_expand(ss, 32, prk, DHKEM_SUITE_ID, sizeof DHKEM_SUITE_ID, PQC_LABEL("shared_secret"), ctx, 2);
    }
    pqc_wipe(sk_e, sizeof sk_e);
    pqc_wipe(dh, sizeof dh);
    pqc_wipe(prk, sizeof prk);
    return rc;
}

/*
 * X-Wing EncapsulateDerand(pk, eseed):
 *   pk = pk_M(1184) || pk_X(32);  (ss_M, ct_M) = ML-KEM-768.EncapsDerand(pk_M, eseed[0:32])
 *   ek_X = eseed[32:64];  ct_X = X25519(ek_X, 9);  ss_X = X25519(ek_X, pk_X)
 *   ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel);  ct = ct_M || ct_X
 */
static int encap_xwing(uint8_t enc[1120], uint8_t ss[32], const uint8_t pk[1216], const uint8_t eseed[64])
{
    uint8_t buf[32 + 32 + 32 + 32 + 6];   /* ss_M || ss_X || ct_X || pk_X || label */
    const uint8_t *pk_x = pk + 1184;
    uint8_t *ct_x = enc + 1088;
    int rc;

    if (pqc_mlkem768_enc_derand(enc, buf, pk, eseed) != 0) {
        rc = PQC_ERR_KEY;
        goto done;
    }
    pqc_port_x25519(ct_x, eseed + 32, X25519_BASE);
    rc = x25519_checked(buf + 32, eseed + 32, pk_x);
    if (rc != PQC_OK)
        goto done;
    memcpy(buf + 64, ct_x, 32);
    memcpy(buf + 96, pk_x, 32);
    memcpy(buf + 128, XWING_LABEL, 6);
    pqc_sha3_256(ss, buf, sizeof buf);
done:
    pqc_wipe(buf, sizeof buf);
    return rc;
}

int pqc_kem_encap_derand(const pqc_kem_info *kem, uint8_t *enc, uint8_t ss[32], const uint8_t *pk,
                         const uint8_t *rand)
{
    int rc = PQC_ERR_UNSUPPORTED;

    switch (kem->scheme) {
    case PQC_KEM_XWING:
        rc = encap_xwing(enc, ss, pk, rand);
        break;
    case PQC_KEM_MLKEM768:
        rc = pqc_mlkem768_enc_derand(enc, ss, pk, rand) == 0 ? PQC_OK : PQC_ERR_KEY;
        break;
#ifndef PQC_CONFIG_NO_MLKEM1024
    case PQC_KEM_MLKEM1024:
        rc = pqc_mlkem1024_enc_derand(enc, ss, pk, rand) == 0 ? PQC_OK : PQC_ERR_KEY;
        break;
#endif
#ifndef PQC_CONFIG_NO_X25519_ONLY
    case PQC_KEM_X25519:
        rc = encap_dhkem_x25519(enc, ss, pk, rand);
        break;
#endif
    default:
        break;
    }
    if (rc != PQC_OK)
        pqc_wipe(ss, 32);
    return rc;
}
