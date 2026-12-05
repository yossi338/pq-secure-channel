# Hybrid post-quantum TLS everywhere (do this in parallel with PQC-2)

PQC-2 protects a short list of sensitive flows end-to-end through TLS terminators. Most
harvest-now-decrypt-later exposure, though, is ordinary TLS on every hop. The cheap, standard fix is
**hybrid PQ key exchange in TLS 1.3**: the group `X25519MLKEM768` (IANA 0x11EC, RFC 10024). It protects
recorded traffic against a future quantum computer while staying at least as strong as X25519 today.
It does **not** help when a TLS endpoint itself is untrusted (inspection box, CDN, stolen
certificate): that is what PQC-2 is for.

## 1. Inventory: which hops are already PQ?

```bash
pqchannel tls-check api.example.com:443        # needs OpenSSL 3.5+ on the machine running it
```

The check offers **only** `X25519MLKEM768`; a successful handshake proves the endpoint negotiates
hybrid PQ key exchange. Run it for every hop on a flow (client → CDN/WAF → load balancer → ingress →
service). Record the result in the crypto inventory.

## 2. Turn it on

The group name is `X25519MLKEM768` everywhere. Keep `X25519` after it for clients that do not support
it yet.

| Component | Setting | Notes |
|---|---|---|
| OpenSSL-based servers (nginx, HAProxy, Apache, Python, Node, .NET on Linux) | needs **OpenSSL 3.5+** | OpenSSL 3.5 offers X25519MLKEM768 by default [S1] |
| nginx | `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` | example: [`deploy/tls/nginx-pq.conf`](../deploy/tls/nginx-pq.conf) [S14] |
| HAProxy | `ssl-default-bind-curves X25519MLKEM768:X25519` (and `ssl-default-server-curves` for backend legs) | [S15] |
| Envoy / service mesh | `ecdh_curves: [X25519MLKEM768, X25519]` in `tls_params` | [S16] |
| Go services | on by default in current Go releases [S6] | nothing to do unless `CurvePreferences` is set |
| Java services | JEP 527 adds hybrid key exchange to the JDK's TLS [S12] | check which JDK release your services can run; until then terminate in a sidecar |
| .NET services | follows the OS TLS stack (OpenSSL 3.5+ on Linux) [S13] | |
| Cloud load balancers | AWS ALB/NLB PQ TLS policies [S17], Google Cloud LB [S18], Azure Front Door key-exchange policy [S19], Cloudflare to origin [S20] | often PQ only on the *client* side by default: check the LB→backend leg separately |
| Browsers | Chrome, Edge and Firefox offer X25519MLKEM768 by default | nothing to do |

Sources [S…] are listed in [`reviews/prior_art.md`](reviews/prior_art.md).

## 3. Verify and keep it on

* Run `pqchannel tls-check` in the deployment pipeline for each public and internal endpoint, and
  fail the pipeline when an endpoint that was PQ stops being PQ (regression from a config change or a
  library downgrade).
* Watch the handshake size: the hybrid key share adds about 1.2 KB to ClientHello. Some old
  middleboxes mishandle ClientHellos split across packets; test through every appliance on the path.
* Certificates stay classical (RSA/ECDSA) for now. Harvest-now-decrypt-later is about key exchange;
  PQ certificates (ML-DSA) are a later, separate step.

## 4. How the pieces fit

```
                 hybrid PQ TLS on EVERY hop (this document)
 client ──TLS(X25519MLKEM768)──► WAF/LB ──TLS(X25519MLKEM768)──► gateway ──► backend
   │                                                               │
   └──────────── PQC-2 (OHTTP + X-Wing), only for flows that ──────┘
                 cross terminators we do not trust to READ the data
```
