package dev.pqchannel;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * PQC-2 client: Oblivious HTTP + X-Wing HPKE, pinned hybrid-signed gateway keys, optional client
 * authentication. Thread-safe; no session state. Requires JDK 25+, no third-party dependencies.
 *
 * <pre>{@code
 * OhttpClient c = OhttpClient.builder("https://api.example.com", "9f0d2a...").build();
 * OhttpClient.Response r = c.send("GET", "/api/accounts/1001", Map.of(), null);
 * System.out.println(r.status() + " " + r.text());
 * }</pre>
 */
public final class OhttpClient {
    private static final SecureRandom RNG = new SecureRandom();
    private static final byte[] CLIENT_AUTH_CONTEXT = "pqchannel ohttp client auth v1".getBytes();

    private final URI base;
    private final String fingerprint, prefix, clientId, authority;
    private final byte[] clientKey;
    private final HttpClient http;
    private final Duration timeout;
    private volatile Ohttp.Bundle bundle;

    public record Response(int status, List<Bhttp.Field> headers, byte[] body) {
        public String text() { return new String(body, StandardCharsets.UTF_8); }

        public String header(String name) { return new Bhttp.Response(status, headers, body).header(name); }
    }

    private OhttpClient(Builder b) {
        base = URI.create(b.baseUrl.replaceAll("/+$", ""));
        fingerprint = b.fingerprint;
        prefix = b.prefix;
        clientId = b.clientId;
        clientKey = b.clientKey;
        timeout = b.timeout;
        authority = base.getAuthority() == null ? "gateway" : base.getAuthority();
        http = b.http != null ? b.http : HttpClient.newBuilder().connectTimeout(b.timeout).build();
    }

    public static Builder builder(String baseUrl, String signerFingerprint) { return new Builder(baseUrl, signerFingerprint); }

    public static final class Builder {
        private final String baseUrl, fingerprint;
        private String prefix = "/pqc/v2", clientId;
        private byte[] clientKey;
        private Duration timeout = Duration.ofSeconds(30);
        private HttpClient http;

        private Builder(String baseUrl, String fingerprint) { this.baseUrl = baseUrl; this.fingerprint = fingerprint; }

        /** Enable client authentication with an encoded pqchannel hybrid private key. */
        public Builder clientAuth(String id, byte[] encodedPrivateKey) { clientId = id; clientKey = encodedPrivateKey.clone(); return this; }

        /** Load a key file written by {@code pqchannel client-keygen}. */
        public Builder clientAuth(String id, Path keyFile) throws IOException {
            Matcher m = Pattern.compile("\"private_key\"\\s*:\\s*\"([A-Za-z0-9+/=]+)\"").matcher(Files.readString(keyFile));
            if (!m.find()) throw new IOException("no private_key in " + keyFile);
            return clientAuth(id, Base64.getDecoder().decode(m.group(1)));
        }

        public Builder prefix(String p) { prefix = p; return this; }

        public Builder timeout(Duration d) { timeout = d; return this; }

        /** Bring your own HttpClient (proxy, TLS trust store, ...). TLS stays an outer layer only. */
        public Builder httpClient(HttpClient c) { http = c; return this; }

        public OhttpClient build() { return new OhttpClient(this); }
    }

    /** Fetch and verify the signed key bundle (cached until it expires). */
    public Ohttp.Bundle keys(boolean refresh) throws PqcException, IOException, InterruptedException {
        Ohttp.Bundle b = bundle;
        long now = System.currentTimeMillis() / 1000;
        if (refresh || b == null || now > b.expiresAt()) {
            HttpResponse<byte[]> r = http.send(HttpRequest.newBuilder(base.resolve(prefix + "/keys")).timeout(timeout).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray());
            if (r.statusCode() != 200) throw new PqcException("cannot fetch gateway key bundle: HTTP " + r.statusCode());
            b = Ohttp.verifyBundle(r.body(), fingerprint, now);
            bundle = b;
        }
        return b;
    }

    public Response send(String method, String path, Map<String, String> headers, byte[] body)
            throws PqcException, IOException, InterruptedException {
        for (String k : headers.keySet()) if (k.toLowerCase().startsWith("pq-")) throw new PqcException("pq-* headers are reserved");
        byte[] rid = new byte[16];
        RNG.nextBytes(rid);
        String requestId = Hex.encode(rid); // reused on retry: the gateway never executes it twice
        HttpResponse<byte[]> r = null;
        Ohttp.PendingRequest pending = null;
        for (int attempt = 1; attempt <= 2; attempt++) {
            pending = new Ohttp.PendingRequest(keys(attempt == 2).configs().get(0));
            byte[] encReq = pending.seal(build(pending, method.toUpperCase(), path, headers, body == null ? new byte[0] : body, requestId));
            r = http.send(HttpRequest.newBuilder(base.resolve(prefix + "/ohttp")).timeout(timeout)
                    .header("content-type", "message/ohttp-req").POST(HttpRequest.BodyPublishers.ofByteArray(encReq)).build(),
                    HttpResponse.BodyHandlers.ofByteArray());
            if (r.statusCode() != 422) break; // 422 = key rotated: refetch the signed bundle, retry with the same id
        }
        if (r.statusCode() != 200) throw new PqcException("gateway rejected the request before decryption: HTTP " + r.statusCode());
        Bhttp.Response inner = Bhttp.Response.decode(pending.openResponse(r.body()));
        if ("duplicate_request".equals(inner.header("pq-error")))
            throw new PqcException.DuplicateRequest("gateway already processed this request id; not executed again");
        return new Response(inner.status(), inner.headers(), inner.content());
    }

    private byte[] build(Ohttp.PendingRequest p, String method, String path, Map<String, String> headers, byte[] body, String rid)
            throws PqcException {
        List<Bhttp.Field> h = new ArrayList<>(Bhttp.fieldsOf(headers));
        h.add(new Bhttp.Field("pq-timestamp", Long.toString(System.currentTimeMillis() / 1000)));
        h.add(new Bhttp.Field("pq-request-id", rid));
        if (clientId != null) h.add(new Bhttp.Field("pq-client-id", clientId));
        Bhttp.Request req = new Bhttp.Request(method, "https", authority, path, h, body);
        if (clientKey != null) {
            try {
                byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(req.encode());
                byte[] sig = Signatures.sign(clientKey, Hpke.cat(p.enc(), digest), CLIENT_AUTH_CONTEXT);
                h.add(new Bhttp.Field("pq-client-sig", Base64.getEncoder().encodeToString(sig)));
                req = new Bhttp.Request(method, "https", authority, path, h, body);
            } catch (java.security.NoSuchAlgorithmException e) {
                throw new PqcException("SHA-256 unavailable", e);
            }
        }
        return req.encode();
    }

    /** {@code java -cp pqchannel.jar dev.pqchannel.OhttpClient --url U --fingerprint F --path P [--method M] [--data D]
     *  [--client-id ID --client-key FILE]} */
    public static void main(String[] args) throws Exception {
        Map<String, String> a = new LinkedHashMap<>();
        for (int i = 0; i + 1 < args.length; i += 2) a.put(args[i].replaceFirst("^--", ""), args[i + 1]);
        Builder b = builder(a.get("url"), a.get("fingerprint"));
        if (a.containsKey("client-id")) b.clientAuth(a.get("client-id"), Path.of(a.get("client-key")));
        Map<String, String> h = a.containsKey("data") ? Map.of("content-type", "application/json") : Map.of();
        byte[] body = a.containsKey("data") ? a.get("data").getBytes(StandardCharsets.UTF_8) : null;
        Response r = b.build().send(a.getOrDefault("method", "GET"), a.get("path"), h, body);
        System.err.println("HTTP " + r.status());
        System.out.println(r.text());
    }
}
