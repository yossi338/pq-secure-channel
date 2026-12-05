package dev.pqchannel;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Oblivious HTTP (RFC 9458) client side, plus the PQC-2 signed key bundle. */
public final class Ohttp {
    private Ohttp() {}

    static final byte[] REQUEST_LABEL = "message/bhttp request".getBytes();
    static final byte[] RESPONSE_LABEL = "message/bhttp response".getBytes();
    static final byte[] BUNDLE_CONTEXT = "pqchannel ohttp keys v1".getBytes();

    public record Suite(int kdf, int aead) {}

    public record KeyConfig(int keyId, int kem, byte[] publicKey, List<Suite> suites) {
        /** First suite this client supports, or null. AES-256-GCM is listed first by the gateway. */
        public Suite preferred() {
            for (Suite s : suites) if (Hpke.supported(kem, s.kdf(), s.aead())) return s;
            return null;
        }
    }

    /** Parse application/ohttp-keys, skipping configs this client cannot use. */
    public static List<KeyConfig> parseKeyList(byte[] data) throws PqcException {
        ByteBuffer b = ByteBuffer.wrap(data);
        List<KeyConfig> out = new ArrayList<>();
        try {
            while (b.hasRemaining()) {
                int n = b.getShort() & 0xffff;
                byte[] c = new byte[n];
                b.get(c);
                ByteBuffer cb = ByteBuffer.wrap(c);
                int keyId = cb.get() & 0xff, kem = cb.getShort() & 0xffff;
                int npk = Hpke.npk(kem);
                if (npk < 0 || cb.remaining() < npk + 2) continue;
                byte[] pk = new byte[npk];
                cb.get(pk);
                int alen = cb.getShort() & 0xffff;
                if (alen != cb.remaining() || alen % 4 != 0 || alen == 0) continue;
                List<Suite> suites = new ArrayList<>();
                while (cb.hasRemaining()) suites.add(new Suite(cb.getShort() & 0xffff, cb.getShort() & 0xffff));
                KeyConfig kc = new KeyConfig(keyId, kem, pk, suites);
                if (kc.preferred() != null) out.add(kc);
            }
        } catch (java.nio.BufferUnderflowException e) {
            throw new PqcException("truncated key list");
        }
        return out;
    }

    /** A verified key bundle. */
    public record Bundle(long issuedAt, long expiresAt, List<KeyConfig> configs) {}

    /**
     * Parse and verify a PQC-2 key bundle: the signer fingerprint must equal {@code pinnedFingerprint},
     * the hybrid signature must verify and the bundle must be within its validity period.
     */
    public static Bundle verifyBundle(byte[] data, String pinnedFingerprint, long nowSeconds) throws PqcException {
        try {
            ByteBuffer b = ByteBuffer.wrap(data);
            byte[] magic = new byte[4];
            b.get(magic);
            if (!Arrays.equals(magic, "PQKB".getBytes()) || b.get() != 1) throw new PqcException("not a PQC-2 key bundle");
            long issued = b.getLong(), expires = b.getLong();
            byte[] keys = new byte[b.getInt()];
            b.get(keys);
            byte[] pk = new byte[b.getShort() & 0xffff];
            b.get(pk);
            int signedLen = b.position();
            byte[] sig = new byte[b.getShort() & 0xffff];
            b.get(sig);
            if (b.hasRemaining()) throw new PqcException("trailing data in key bundle");
            String fp = Signatures.fingerprint(pk);
            if (!fp.equalsIgnoreCase(pinnedFingerprint.replace(":", "")))
                throw new PqcException("key bundle signer fingerprint MISMATCH - possible impersonation");
            Signatures.verify(pk, Arrays.copyOf(data, signedLen), sig, BUNDLE_CONTEXT);
            if (nowSeconds + 300 < issued || nowSeconds > expires) throw new PqcException("key bundle expired or not yet valid");
            List<KeyConfig> configs = parseKeyList(keys);
            if (configs.isEmpty()) throw new PqcException("no supported key configuration in bundle");
            return new Bundle(issued, expires, configs);
        } catch (java.nio.BufferUnderflowException e) {
            throw new PqcException("truncated key bundle");
        } catch (GeneralSecurityException e) {
            throw new PqcException("key bundle verification error", e);
        }
    }

    /** Encapsulation in two steps, so {@code enc} is known before sealing (needed for client authentication). */
    public static final class PendingRequest {
        private final KeyConfig cfg;
        private final Suite suite;
        private final byte[] header, enc;
        private final Hpke.Context ctx;

        public PendingRequest(KeyConfig cfg) throws PqcException {
            this.cfg = cfg;
            this.suite = cfg.preferred();
            if (suite == null) throw new PqcException("no supported suite");
            header = Hpke.cat(new byte[] {(byte) cfg.keyId()}, Hpke.i2osp(cfg.kem(), 2), Hpke.i2osp(suite.kdf(), 2),
                    Hpke.i2osp(suite.aead(), 2));
            byte[][] encOut = new byte[1][];
            try {
                ctx = Hpke.setupSender(cfg.kem(), suite.kdf(), suite.aead(), cfg.publicKey(),
                        Hpke.cat(REQUEST_LABEL, new byte[] {0}, header), encOut);
            } catch (GeneralSecurityException e) {
                throw new PqcException("HPKE setup failed", e);
            }
            enc = encOut[0];
        }

        public byte[] enc() { return enc.clone(); }

        public byte[] seal(byte[] request) throws PqcException {
            try {
                return Hpke.cat(header, enc, ctx.seal(new byte[0], request));
            } catch (GeneralSecurityException e) {
                throw new PqcException("HPKE seal failed", e);
            }
        }

        /** Decrypt message/ohttp-res (RFC 9458 section 4.4). */
        public byte[] openResponse(byte[] encResponse) throws PqcException {
            int n = 32; // max(Nn=12, Nk=32) for both supported AEADs
            if (encResponse.length < n + 16) throw new PqcException("encapsulated response too short");
            try {
                byte[] secret = ctx.export(RESPONSE_LABEL, n);
                byte[] prk = Hpke.hkdfExtract(Hpke.cat(enc, Arrays.copyOf(encResponse, n)), secret);
                byte[] key = Hpke.hkdfExpand(prk, "key".getBytes(), 32), iv = Hpke.hkdfExpand(prk, "nonce".getBytes(), 12);
                return Hpke.aead(suite.aead(), javax.crypto.Cipher.DECRYPT_MODE, key, iv, new byte[0],
                        Arrays.copyOfRange(encResponse, n, encResponse.length));
            } catch (GeneralSecurityException e) {
                throw new PqcException("response authentication FAILED - modified or forged by an intermediary");
            }
        }

        KeyConfig config() { return cfg; }
    }
}
