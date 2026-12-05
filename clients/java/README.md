# pqchannel Java client (PQC-2)

Post-quantum Oblivious HTTP client for the pqchannel gateway. **JDK 25+, zero third-party dependencies**
(ML-KEM, ML-DSA, X25519, Ed25519, SHA3-256, AES-GCM and ChaCha20-Poly1305 all come from the JDK).

```java
import dev.pqchannel.OhttpClient;
import java.nio.file.Path;
import java.util.Map;

OhttpClient client = OhttpClient.builder("https://api.example.com", "<pinned signer fingerprint>")
        .clientAuth("billing", Path.of("billing.json"))   // optional, key from `pqchannel client-keygen`
        .build();

OhttpClient.Response r = client.send("POST", "/api/orders",
        Map.of("content-type", "application/json"), "{\"account_id\":\"1001\"}".getBytes());
System.out.println(r.status() + " " + r.text());
```

* Thread-safe; share one client.
* Fetches the gateway's signed key bundle, checks the pinned fingerprint and the Ed25519 + ML-DSA-65
  signature, caches it until it expires, refetches on key rotation (HTTP 422).
* Retries reuse the request id, so the gateway never executes a request twice
  (`PqcException.DuplicateRequest` tells you the first attempt may have run).
* TLS is still used underneath; pass your own `HttpClient` via `.httpClient(...)` for proxies or trust
  stores. Security does not depend on it.

## Build and test

```bash
mvn package                                    # target/pqchannel-client-0.3.0.jar
# or without Maven:
javac -d out $(find src -name '*.java')
java -cp out dev.pqchannel.SelfTest ../../tests/kat        # RFC 9180 + RFC 9292 vectors, offline
../../scripts/interop_java.sh                               # live against the Python gateway
```

CLI: `java -jar target/pqchannel-client-0.3.0.jar --url https://gw:9443 --fingerprint <fp> --path /api/x`.

## Supported

| | |
|---|---|
| KEMs | X-Wing (0x647A, default), ML-KEM-768 (0x0041), DHKEM-X25519 (0x0020) |
| KDF / AEAD | HKDF-SHA256 / AES-256-GCM, ChaCha20-Poly1305 |
| Signer / client signatures | hybrid Ed25519 + ML-DSA-65 (0x32) or + ML-DSA-87 (0x33) |
| Not yet | ML-KEM-1024 and MLKEM1024-P384 gateway keys, pure-ML-DSA signers (the JDK has no ML-DSA context-string API) |

Older JDKs (17/21) have no ML-KEM: use a sidecar, or port `Hpke.encap` to Bouncy Castle (1.79+).
