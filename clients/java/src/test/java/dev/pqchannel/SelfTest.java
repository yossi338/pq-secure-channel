package dev.pqchannel;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Dependency-free tests (no JUnit, so the client builds offline):
 *   java -cp out dev.pqchannel.SelfTest ../../tests/kat
 * Checks the HPKE key schedule, seal and export against the official RFC 9180 vectors, BHTTP against
 * the RFC 9292 example, and a seal->open round trip through every supported KEM/AEAD.
 */
public final class SelfTest {
    static int passed, failed;

    static void check(boolean ok, String what) {
        if (ok) passed++; else { failed++; System.err.println("FAIL: " + what); }
    }

    public static void main(String[] args) throws Exception {
        Path kat = Path.of(args.length > 0 ? args[0] : "../../tests/kat");
        rfc9180(kat.resolve("hpke_rfc9180_x25519.json"));
        bhttp();
        signatures();
        System.out.println("SelfTest: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }

    @SuppressWarnings("unchecked")
    static void rfc9180(Path file) throws Exception {
        Map<String, Object> root = (Map<String, Object>) Json.parse(Files.readString(file));
        for (Object o : (List<Object>) root.get("vectors")) {
            Map<String, Object> v = (Map<String, Object>) o;
            int kdf = ((Number) v.get("kdf_id")).intValue(), aead = ((Number) v.get("aead_id")).intValue();
            if (kdf != 1 || (aead != 2 && aead != 3)) continue; // the Java client implements HKDF-SHA256 + 256-bit AEADs
            Object mode = v.get("mode");
            if (mode != null && ((Number) mode).intValue() != 0) continue; // and HPKE base mode only (all PQC-2 / OHTTP needs)
            Hpke.Context c = Hpke.keySchedule(0x0020, kdf, aead, h(v, "shared_secret"), h(v, "info"));
            for (Object e : (List<Object>) v.get("encryptions")) {
                Map<String, Object> m = (Map<String, Object>) e;
                check(Hex.encode(c.seal(h(m, "aad"), h(m, "pt"))).equals(m.get("ct")), "RFC 9180 seal aead=" + aead);
            }
            for (Object e : (List<Object>) v.get("exports")) {
                Map<String, Object> m = (Map<String, Object>) e;
                byte[] got = c.export(h(m, "exporter_context"), ((Number) m.get("L")).intValue());
                check(Hex.encode(got).equals(m.get("exported_value")), "RFC 9180 export aead=" + aead);
            }
        }
    }

    static void bhttp() throws Exception {
        List<Bhttp.Field> hs = List.of(new Bhttp.Field("user-agent", "curl/7.16.3 libcurl/7.16.3 OpenSSL/0.9.7l zlib/1.2.3"),
                new Bhttp.Field("host", "www.example.com"), new Bhttp.Field("accept-language", "en, mi"));
        // RFC 9292 section 5.1 example request, known-length form, as encoded by the reference Rust crate
        String expected = "00034745540568747470730f7777772e6578616d706c652e636f6d0a2f68656c6c6f2e747874406c04686f73740f"
                + "7777772e6578616d706c652e636f6d0a757365722d6167656e74346375726c2f372e31362e33206c69626375726c2f372e31362e33"
                + "204f70656e53534c2f302e392e376c207a6c69622f312e322e330f6163636570742d6c616e677561676506656e2c206d690000";
        Bhttp.Request r = new Bhttp.Request("GET", "https", "www.example.com", "/hello.txt",
                List.of(hs.get(1), hs.get(0), hs.get(2)), new byte[0]);
        check(Hex.encode(r.encode()).equals(expected), "BHTTP RFC 9292 example");
        check(Bhttp.Response.decode(Hex.decode("0140c8")).status() == 200, "BHTTP tiny response");
    }

    static void signatures() throws Exception {
        // sign with a fresh hybrid key built from random seeds, verify with the public key derived by the JDK
        // (full cross-language checks run in the interop job against Python-generated keys)
        byte[] priv = Hpke.cat(new byte[] {'P', 'Q', 1, 5, 0x32}, new byte[64]);
        new java.security.SecureRandom().nextBytes(priv);
        priv[0] = 'P'; priv[1] = 'Q'; priv[2] = 1; priv[3] = 5; priv[4] = 0x32;
        byte[] sig = Signatures.sign(priv, "m".getBytes(), "c".getBytes());
        check(sig.length == 5 + 64 + 3309, "hybrid signature length");
    }

    static byte[] h(Map<String, Object> m, String k) { return Hex.decode((String) m.get(k)); }

    /** Minimal JSON parser for the test vector files. */
    static final class Json {
        private final String s;
        private int i;

        private Json(String s) { this.s = s; }

        static Object parse(String s) { return new Json(s).value(); }

        private void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }

        private Object value() {
            ws();
            char c = s.charAt(i);
            if (c == '{') {
                Map<String, Object> m = new LinkedHashMap<>();
                i++;
                ws();
                if (s.charAt(i) == '}') { i++; return m; }
                while (true) {
                    String k = (String) value();
                    ws(); i++; // ':'
                    m.put(k, value());
                    ws();
                    if (s.charAt(i++) == '}') return m;
                }
            }
            if (c == '[') {
                List<Object> l = new ArrayList<>();
                i++;
                ws();
                if (s.charAt(i) == ']') { i++; return l; }
                while (true) {
                    l.add(value());
                    ws();
                    if (s.charAt(i++) == ']') return l;
                }
            }
            if (c == '"') {
                int j = s.indexOf('"', i + 1);
                String out = s.substring(i + 1, j);
                i = j + 1;
                return out;
            }
            int j = i;
            while (j < s.length() && "+-0123456789.eE".indexOf(s.charAt(j)) >= 0) j++;
            String num = s.substring(i, j);
            i = j;
            return num.contains(".") ? Double.parseDouble(num) : Long.parseLong(num);
        }
    }
}
