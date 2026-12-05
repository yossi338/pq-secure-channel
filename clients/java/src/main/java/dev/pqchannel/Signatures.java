package dev.pqchannel;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;

/**
 * pqchannel hybrid signatures ("Ed25519+ML-DSA-65", scheme 0x32, and "Ed25519+ML-DSA-87", 0x33).
 * Both algorithms sign the same domain-separated message, and BOTH must verify:
 * {@code "pqchannel composite signature v1\0" || scheme_id || len(context) || context || message}.
 * Encoded objects start with the 5-byte header {@code "PQ" 0x01 kind scheme}.
 */
public final class Signatures {
    private Signatures() {}

    static final byte KIND_SIG_PUBLIC = 0x04, KIND_SIG_PRIVATE = 0x05, KIND_SIGNATURE = 0x06;
    private static final byte[] LABEL = "pqchannel composite signature v1\0".getBytes();
    private static final byte[] SPKI_ED25519 = Hex.decode("302a300506032b6570032100");
    private static final byte[] PKCS8_ED25519 = Hex.decode("302e020100300506032b657004220420");

    private record Scheme(int id, String mldsa, int pkLen, int sigLen, byte[] spki, byte[] pkcs8) {}

    private static final Scheme D65 = new Scheme(0x32, "ML-DSA-65", 1952, 3309,
            Hex.decode("308207b2300b0609608648016503040312038207a100"),
            Hex.decode("3034020100300b060960864801650304031204228020"));
    private static final Scheme D87 = new Scheme(0x33, "ML-DSA-87", 2592, 4627,
            Hex.decode("30820a32300b060960864801650304031303820a2100"),
            Hex.decode("3034020100300b060960864801650304031304228020"));

    private static Scheme scheme(int id) throws PqcException {
        if (id == 0x32) return D65;
        if (id == 0x33) return D87;
        throw new PqcException("unsupported signature scheme 0x" + Integer.toHexString(id)
                + " (the Java client supports hybrid Ed25519+ML-DSA-65/87)");
    }

    private static Scheme parse(byte[] obj, byte kind) throws PqcException {
        if (obj.length < 5 || obj[0] != 'P' || obj[1] != 'Q' || obj[2] != 1 || obj[3] != kind)
            throw new PqcException("not a pqchannel signature object of kind " + kind);
        return scheme(obj[4] & 0xff);
    }

    private static byte[] composite(int schemeId, byte[] context, byte[] message) {
        return Hpke.cat(LABEL, new byte[] {(byte) schemeId, (byte) context.length}, context, message);
    }

    /** SHA-256("pqchannel signer v1\0" || encoded public key), hex. Clients pin this value. */
    public static String fingerprint(byte[] publicKey) throws GeneralSecurityException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update("pqchannel signer v1\0".getBytes());
        return Hex.encode(md.digest(publicKey));
    }

    public static void verify(byte[] publicKey, byte[] message, byte[] signature, byte[] context) throws PqcException {
        Scheme s = parse(publicKey, KIND_SIG_PUBLIC);
        Scheme t = parse(signature, KIND_SIGNATURE);
        if (s.id() != t.id() || publicKey.length != 5 + 32 + s.pkLen() || signature.length != 5 + 64 + s.sigLen())
            throw new PqcException("signature/key scheme or length mismatch");
        byte[] m = composite(s.id(), context, message);
        try {
            Signature ed = Signature.getInstance("Ed25519");
            ed.initVerify(Hpke.publicKey("Ed25519", SPKI_ED25519, Arrays.copyOfRange(publicKey, 5, 37)));
            ed.update(m);
            boolean ok1 = ed.verify(Arrays.copyOfRange(signature, 5, 69));
            Signature ml = Signature.getInstance("ML-DSA");
            PublicKey mk = Hpke.publicKey("ML-DSA", s.spki(), Arrays.copyOfRange(publicKey, 37, publicKey.length));
            ml.initVerify(mk);
            ml.update(m);
            boolean ok2 = ml.verify(Arrays.copyOfRange(signature, 69, signature.length));
            if (!(ok1 && ok2)) throw new PqcException("hybrid signature verification FAILED");
        } catch (GeneralSecurityException e) {
            throw new PqcException("signature verification error", e);
        }
    }

    /** Sign with an encoded pqchannel hybrid private key (5-byte header || Ed25519 seed || ML-DSA seed). */
    public static byte[] sign(byte[] privateKey, byte[] message, byte[] context) throws PqcException {
        Scheme s = parse(privateKey, KIND_SIG_PRIVATE);
        if (privateKey.length != 5 + 32 + 32) throw new PqcException("bad private key length");
        byte[] m = composite(s.id(), context, message);
        try {
            KeyFactory edF = KeyFactory.getInstance("Ed25519");
            PrivateKey ed = edF.generatePrivate(new PKCS8EncodedKeySpec(Hpke.cat(PKCS8_ED25519, Arrays.copyOfRange(privateKey, 5, 37))));
            PrivateKey ml = KeyFactory.getInstance("ML-DSA").generatePrivate(
                    new PKCS8EncodedKeySpec(Hpke.cat(s.pkcs8(), Arrays.copyOfRange(privateKey, 37, 69))));
            Signature a = Signature.getInstance("Ed25519");
            a.initSign(ed);
            a.update(m);
            Signature b = Signature.getInstance("ML-DSA");
            b.initSign(ml);
            b.update(m);
            return Hpke.cat(new byte[] {'P', 'Q', 1, KIND_SIGNATURE, (byte) s.id()}, a.sign(), b.sign());
        } catch (GeneralSecurityException e) {
            throw new PqcException("signing failed", e);
        }
    }
}
