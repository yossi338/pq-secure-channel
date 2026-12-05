package dev.pqchannel;

import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.ArrayList;
import java.util.List;

/**
 * Java client against a live Python PQC-2 gateway (run by scripts/interop_java.sh and CI):
 *   java -cp out dev.pqchannel.InteropTest URL FINGERPRINT CLIENT_ID CLIENT_KEY_FILE
 */
public final class InteropTest {
    public static void main(String[] a) throws Exception {
        String url = a[0], fp = a[1], cid = a[2];
        Path key = Path.of(a[3]);
        int ok = 0;

        OhttpClient anon = OhttpClient.builder(url, fp).build();
        OhttpClient.Response r = anon.send("GET", "/api/accounts/1001", Map.of(), null);
        must(r.status() == 200 && r.text().contains("Israel Israeli"), "GET via X-Wing OHTTP: " + r.status());
        ok++;

        r = anon.send("POST", "/api/orders", Map.of("content-type", "application/json"),
                "{\"account_id\":\"1001\",\"amount\":12,\"description\":\"from java\"}".getBytes());
        must(r.status() == 200 && r.text().contains("from java"), "POST: " + r.status());
        ok++;

        OhttpClient authed = OhttpClient.builder(url, fp).clientAuth(cid, key).build();
        r = authed.send("GET", "/api/accounts/1001", Map.of(), null);
        must(r.status() == 200, "client-authenticated GET (Java hybrid signature verified by Python): " + r.status());
        ok++;

        OhttpClient wrongId = OhttpClient.builder(url, fp).clientAuth("nobody", key).build();
        r = wrongId.send("GET", "/api/accounts/1001", Map.of(), null);
        must(r.status() == 401, "unknown client must get 401, got " + r.status());
        ok++;

        try {
            OhttpClient.builder(url, "00".repeat(32)).build().send("GET", "/api/accounts/1001", Map.of(), null);
            must(false, "wrong pin accepted");
        } catch (PqcException e) {
            must(e.getMessage().contains("MISMATCH"), "wrong pin message: " + e.getMessage());
            ok++;
        }

        ExecutorService ex = Executors.newFixedThreadPool(8);
        List<Future<Integer>> fs = new ArrayList<>();
        for (int i = 0; i < 32; i++) fs.add(ex.submit(() -> anon.send("GET", "/api/accounts/1001", Map.of(), null).status()));
        for (Future<Integer> f : fs) must(f.get() == 200, "concurrent request");
        ex.shutdown();
        ok++;

        System.out.println("InteropTest: " + ok + " checks passed (Java client <-> Python gateway)");
    }

    static void must(boolean cond, String msg) {
        if (!cond) { System.err.println("FAIL: " + msg); System.exit(1); }
    }
}
