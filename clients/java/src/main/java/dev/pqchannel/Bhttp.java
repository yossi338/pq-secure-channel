package dev.pqchannel;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Binary HTTP (RFC 9292): known-length encoding; decoding of known-length and indeterminate-length messages. */
public final class Bhttp {
    private Bhttp() {}

    public record Field(String name, String value) {}

    public record Request(String method, String scheme, String authority, String path, List<Field> headers, byte[] content) {
        public byte[] encode() {
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            varint(o, 0);
            for (String s : new String[] {method, scheme, authority, path}) lp(o, s.getBytes(StandardCharsets.ISO_8859_1));
            fields(o, headers);
            lp(o, content);
            fields(o, List.of());
            return o.toByteArray();
        }
    }

    public record Response(int status, List<Field> headers, byte[] content) {
        public String header(String name) {
            String n = name.toLowerCase(Locale.ROOT);
            List<String> vals = new ArrayList<>();
            for (Field f : headers) if (f.name().equals(n)) vals.add(f.value());
            return vals.isEmpty() ? null : String.join(", ", vals);
        }

        public static Response decode(byte[] data) throws PqcException {
            Reader r = new Reader(data);
            long fi = r.varint();
            if (fi != 1 && fi != 3) throw new PqcException("not a BHTTP response");
            boolean ind = fi == 3;
            long status;
            while (true) {
                status = r.varint();
                if (status >= 100 && status <= 199) { r.fields(ind); continue; }
                if (status < 200 || status > 599) throw new PqcException("invalid status " + status);
                break;
            }
            List<Field> h = r.fields(ind);
            byte[] content = r.content(ind);
            r.fields(ind);
            r.finish();
            return new Response((int) status, h, content);
        }
    }

    static void varint(ByteArrayOutputStream o, long v) {
        if (v < 0x40) o.write((int) v);
        else if (v < 0x4000) { o.write((int) (0x40 | (v >> 8))); o.write((int) v & 0xff); }
        else if (v < 0x40000000L) o.writeBytes(Hpke.i2osp(v | 0x80000000L, 4));
        else o.writeBytes(Hpke.i2osp(v | 0xC000000000000000L, 8));
    }

    static void lp(ByteArrayOutputStream o, byte[] b) {
        varint(o, b.length);
        o.writeBytes(b);
    }

    static void fields(ByteArrayOutputStream o, List<Field> fs) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (Field f : fs) {
            lp(body, f.name().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.ISO_8859_1));
            lp(body, f.value().getBytes(StandardCharsets.ISO_8859_1));
        }
        lp(o, body.toByteArray());
    }

    public static List<Field> fieldsOf(Map<String, String> m) {
        List<Field> out = new ArrayList<>();
        m.forEach((k, v) -> out.add(new Field(k.toLowerCase(Locale.ROOT), v)));
        return out;
    }

    static final class Reader {
        private final byte[] d;
        private int i;

        Reader(byte[] d) { this.d = d; }

        boolean eof() { return i >= d.length; }

        long varint() throws PqcException {
            if (eof()) throw new PqcException("truncated varint");
            int n = 1 << ((d[i] & 0xff) >> 6);
            if (i + n > d.length) throw new PqcException("truncated varint");
            long v = d[i] & 0x3f;
            for (int k = 1; k < n; k++) v = (v << 8) | (d[i + k] & 0xff);
            i += n;
            return v;
        }

        byte[] take(long n) throws PqcException {
            if (n < 0 || i + n > d.length) throw new PqcException("truncated message");
            byte[] out = java.util.Arrays.copyOfRange(d, i, i + (int) n);
            i += (int) n;
            return out;
        }

        byte[] lp() throws PqcException { return take(varint()); }

        List<Field> fields(boolean ind) throws PqcException {
            List<Field> out = new ArrayList<>();
            if (eof()) return out;
            if (!ind) {
                Reader b = new Reader(lp());
                while (!b.eof()) out.add(new Field(str(b.lp()), str(b.lp())));
                return out;
            }
            while (true) {
                byte[] name = lp();
                if (name.length == 0) return out;
                out.add(new Field(str(name), str(lp())));
            }
        }

        byte[] content(boolean ind) throws PqcException {
            if (eof()) return new byte[0];
            if (!ind) return lp();
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            while (true) {
                byte[] c = lp();
                if (c.length == 0) return o.toByteArray();
                o.writeBytes(c);
            }
        }

        void finish() throws PqcException {
            for (int k = i; k < d.length; k++) if (d[k] != 0) throw new PqcException("trailing data after message");
        }

        private static String str(byte[] b) { return new String(b, StandardCharsets.ISO_8859_1); }
    }
}
