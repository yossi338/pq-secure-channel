package dev.pqchannel;

import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * HPKE (RFC 9180) base mode, sender side plus the export interface, for the KEMs PQC-2 uses:
 * X-Wing (MLKEM768-X25519, 0x647A), ML-KEM-768 (0x0041) and DHKEM(X25519, HKDF-SHA256) (0x0020).
 * KDF HKDF-SHA256; AEAD AES-256-GCM (0x0002) or ChaCha20-Poly1305 (0x0003).
 *
 * <p>All primitives come from the JDK (25+): ML-KEM (JEP 496), X25519, SHA3-256, HMAC, AES-GCM,
 * ChaCha20-Poly1305. Byte-for-byte compatibility with the Python implementation, pyca/cryptography and
 * the Rust ohttp crate is checked in CI (see SelfTest and the interop job).
 */
public final class Hpke {
    private Hpke() {}

    public static final int KEM_X25519 = 0x0020, KEM_MLKEM768 = 0x0041, KEM_XWING = 0x647A;
    public static final int KDF_HKDF_SHA256 = 0x0001;
    public static final int AEAD_AES_256_GCM = 0x0002, AEAD_CHACHA20_POLY1305 = 0x0003;

    private static final byte[] HPKE_V1 = "HPKE-v1".getBytes();
    private static final byte[] XWING_LABEL = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};
    // SubjectPublicKeyInfo prefixes for raw keys
    private static final byte[] SPKI_X25519 = Hex.decode("302a300506032b656e032100");
    private static final byte[] SPKI_MLKEM768 = Hex.decode("308204b2300b0609608648016503040402038204a100");

    public static boolean supported(int kem, int kdf, int aead) {
        return (kem == KEM_XWING || kem == KEM_MLKEM768 || kem == KEM_X25519) && kdf == KDF_HKDF_SHA256
                && (aead == AEAD_AES_256_GCM || aead == AEAD_CHACHA20_POLY1305);
    }

    public static int npk(int kem) {
        return switch (kem) {
            case KEM_XWING -> 1216;
            case KEM_MLKEM768 -> 1184;
            case KEM_X25519 -> 32;
            case 0x0042 -> 1568;
            case 0x0051 -> 1665;
            default -> -1;
        };
    }

    /** Result of a KEM encapsulation. */
    public record Encap(byte[] sharedSecret, byte[] enc) {}

    // ------------------------------------------------------------------ KEMs
    public static Encap encap(int kem, byte[] pk) throws GeneralSecurityException {
        if (pk.length != npk(kem)) throw new GeneralSecurityException("bad public key length for KEM " + kem);
        return switch (kem) {
            case KEM_XWING -> {
                byte[] pkM = Arrays.copyOfRange(pk, 0, 1184), pkX = Arrays.copyOfRange(pk, 1184, 1216);
                KEM.Encapsulated m = KEM.getInstance("ML-KEM").newEncapsulator(publicKey("ML-KEM", SPKI_MLKEM768, pkM)).encapsulate();
                byte[][] x = x25519Encap(pkX);   // {ss, ephemeral public}
                byte[] ss = sha3(cat(m.key().getEncoded(), x[0], x[1], pkX, XWING_LABEL));
                yield new Encap(ss, cat(m.encapsulation(), x[1]));
            }
            case KEM_MLKEM768 -> {
                KEM.Encapsulated m = KEM.getInstance("ML-KEM").newEncapsulator(publicKey("ML-KEM", SPKI_MLKEM768, pk)).encapsulate();
                yield new Encap(m.key().getEncoded(), m.encapsulation());
            }
            case KEM_X25519 -> {
                byte[][] x = x25519Encap(pk);
                byte[] suite = cat("KEM".getBytes(), i2osp(KEM_X25519, 2));
                byte[] prk = labeledExtract(suite, new byte[0], "eae_prk", x[0]);
                yield new Encap(labeledExpand(suite, prk, "shared_secret", cat(x[1], pk), 32), x[1]);
            }
            default -> throw new GeneralSecurityException("unsupported KEM " + kem);
        };
    }

    private static byte[][] x25519Encap(byte[] pkR) throws GeneralSecurityException {
        KeyPair eph = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(eph.getPrivate());
        ka.doPhase(publicKey("X25519", SPKI_X25519, pkR), true);
        byte[] dh = ka.generateSecret();
        if (Arrays.equals(dh, new byte[32])) throw new GeneralSecurityException("X25519 low-order point");
        byte[] encoded = eph.getPublic().getEncoded();
        return new byte[][] {dh, Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length)};
    }

    static PublicKey publicKey(String alg, byte[] spkiPrefix, byte[] raw) throws GeneralSecurityException {
        return KeyFactory.getInstance(alg).generatePublic(new X509EncodedKeySpec(cat(spkiPrefix, raw)));
    }

    // ------------------------------------------------------------- key schedule
    static byte[] suiteId(int kem, int kdf, int aead) {
        return cat("HPKE".getBytes(), i2osp(kem, 2), i2osp(kdf, 2), i2osp(aead, 2));
    }

    public static Context setupSender(int kem, int kdf, int aead, byte[] pk, byte[] info, byte[][] encOut)
            throws GeneralSecurityException {
        if (!supported(kem, kdf, aead)) throw new GeneralSecurityException("unsupported HPKE suite");
        Encap e = encap(kem, pk);
        encOut[0] = e.enc();
        return keySchedule(kem, kdf, aead, e.sharedSecret(), info);
    }

    public static Context keySchedule(int kem, int kdf, int aead, byte[] ss, byte[] info) throws GeneralSecurityException {
        byte[] sid = suiteId(kem, kdf, aead);
        byte[] pskIdHash = labeledExtract(sid, new byte[0], "psk_id_hash", new byte[0]);
        byte[] infoHash = labeledExtract(sid, new byte[0], "info_hash", info);
        byte[] ctx = cat(new byte[] {0}, pskIdHash, infoHash);
        byte[] secret = labeledExtract(sid, ss, "secret", new byte[0]);
        return new Context(aead, sid, labeledExpand(sid, secret, "key", ctx, 32),
                labeledExpand(sid, secret, "base_nonce", ctx, 12), labeledExpand(sid, secret, "exp", ctx, 32));
    }

    /** An HPKE context. Not thread-safe. */
    public static final class Context {
        private final int aead;
        private final byte[] sid, key, baseNonce, exporterSecret;
        private long seq;

        Context(int aead, byte[] sid, byte[] key, byte[] baseNonce, byte[] exporterSecret) {
            this.aead = aead; this.sid = sid; this.key = key; this.baseNonce = baseNonce; this.exporterSecret = exporterSecret;
        }

        private byte[] nonce() {
            byte[] n = baseNonce.clone();
            byte[] s = i2osp(seq, 12);
            for (int i = 0; i < 12; i++) n[i] ^= s[i];
            return n;
        }

        public byte[] seal(byte[] aad, byte[] pt) throws GeneralSecurityException {
            byte[] ct = Hpke.aead(aead, Cipher.ENCRYPT_MODE, key, nonce(), aad, pt);
            seq++;
            return ct;
        }

        public byte[] open(byte[] aad, byte[] ct) throws GeneralSecurityException {
            byte[] pt = Hpke.aead(aead, Cipher.DECRYPT_MODE, key, nonce(), aad, ct);
            seq++;
            return pt;
        }

        public byte[] export(byte[] exporterContext, int length) throws GeneralSecurityException {
            return labeledExpand(sid, exporterSecret, "sec", exporterContext, length);
        }
    }

    // ------------------------------------------------------------- primitives
    static byte[] aead(int aead, int mode, byte[] key, byte[] nonce, byte[] aad, byte[] data) throws GeneralSecurityException {
        Cipher c;
        if (aead == AEAD_AES_256_GCM) {
            c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        } else if (aead == AEAD_CHACHA20_POLY1305) {
            c = Cipher.getInstance("ChaCha20-Poly1305");
            c.init(mode, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
        } else {
            throw new GeneralSecurityException("unsupported AEAD " + aead);
        }
        c.updateAAD(aad);
        return c.doFinal(data);
    }

    public static byte[] hkdfExtract(byte[] salt, byte[] ikm) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(salt.length == 0 ? new byte[32] : salt, "HmacSHA256"));
        return mac.doFinal(ikm);
    }

    public static byte[] hkdfExpand(byte[] prk, byte[] info, int length) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] t = new byte[0];
        for (int i = 1; out.size() < length; i++) {
            mac.update(t);
            mac.update(info);
            mac.update((byte) i);
            t = mac.doFinal();
            out.writeBytes(t);
        }
        return Arrays.copyOf(out.toByteArray(), length);
    }

    static byte[] labeledExtract(byte[] sid, byte[] salt, String label, byte[] ikm) throws GeneralSecurityException {
        return hkdfExtract(salt, cat(HPKE_V1, sid, label.getBytes(), ikm));
    }

    static byte[] labeledExpand(byte[] sid, byte[] prk, String label, byte[] info, int len) throws GeneralSecurityException {
        return hkdfExpand(prk, cat(i2osp(len, 2), HPKE_V1, sid, label.getBytes(), info), len);
    }

    static byte[] sha3(byte[] data) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA3-256").digest(data);
    }

    static byte[] i2osp(long v, int w) {
        byte[] out = new byte[w];
        for (int i = w - 1; i >= 0 && i >= w - 8; i--, v >>>= 8) out[i] = (byte) v;
        return out;
    }

    static byte[] cat(byte[]... parts) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        for (byte[] p : parts) o.writeBytes(p);
        return o.toByteArray();
    }
}
