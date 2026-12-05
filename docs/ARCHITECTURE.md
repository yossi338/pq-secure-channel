# pq-secure-channel — Architecture Document: From POC to Production

> **Status:** Draft for discussion (v0.2) · **Date:** December 2026 · **Audience:** systems analysis team lead, architects, information security, infrastructure and DevOps
> **Scope:** the PQC-1 protocol and the `pqchannel` Python package as implemented in the POC, and the path to turning them into an enterprise production service.
>
> A Hebrew copy of this document is kept in [`docs/he/ARCHITECTURE.md`](he/ARCHITECTURE.md).

> **Update v0.3 (December 2026).** The recommendations of §9 and of `docs/reviews/` were implemented:
> * The **target channel is now PQC-2 = Oblivious HTTP (RFC 9458) + Binary HTTP (RFC 9292) + HPKE with
>   X-Wing** ([PROTOCOL_PQC2.md](PROTOCOL_PQC2.md)). It is stateless, so §6.3–§6.5 (session table,
>   in-order records, rekey) apply only to PQC-1, which remains as a legacy option for flows that need
>   per-session forward secrecy. The replay concern of §6.4 is handled by a replay cache plus request ids.
> * The self-designed KEM combiner and envelope format were replaced by X-Wing / MLKEM1024-P384 and HPKE.
> * §5.1–§5.3 are implemented as: an offline/HSM **signer** that signs short-lived gateway key bundles,
>   daily key rotation with automatic reload, and pluggable signers (file, secret manager, external
>   HSM/KMS command) - [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md). §5.5 (client authentication) is implemented.
> * A **Java client** (JDK 25, no dependencies) interoperates with the gateway in CI.
> * Hybrid PQ TLS rollout guide and checker: [PQ_TLS.md](PQ_TLS.md). External review package:
>   [reviews/EXTERNAL_REVIEW_SCOPE.md](reviews/EXTERNAL_REVIEW_SCOPE.md).
> The rest of this document (threat model, deployment patterns, operations, regulation) is unchanged.

---

## Table of contents

1. [Executive summary](#1-executive-summary)
2. [Problem statement](#2-problem-statement)
3. [Threat model](#3-threat-model)
4. [Target architecture](#4-target-architecture)
5. [Key and identity management](#5-key-and-identity-management)
6. [Scalability and high availability](#6-scalability-and-high-availability)
7. [Security operations](#7-security-operations)
8. [Standards and regulation](#8-standards-and-regulation)
9. [Roadmap: POC → pilot → production](#9-roadmap-poc--pilot--production)
10. [Risks and open decisions](#10-risks-and-open-decisions)
11. [Appendix: PQC-1 protocol details](#11-appendix-pqc-1-protocol-details)
12. [Sources](#12-sources)

---

## 1. Executive summary

**What we built.** `pq-secure-channel` is an end-to-end encrypted channel **at the application layer** that runs *inside* ordinary HTTPS and is based on the post-quantum algorithms standardized by NIST: ML-KEM-768 (FIPS 203) for key exchange and ML-DSA-65 (FIPS 204) for signatures. Each is combined (hybrid) with a classical algorithm (X25519 / Ed25519), so the channel stays secure as long as *either* of the two remains unbroken.

> **What "end-to-end" means here.** The channel runs between the client SDK and the server-side endpoint that terminates PQC-1. In the PQ Gateway pattern (Pattern B, which the POC implements) that endpoint is the gateway: protection is **client → gateway**, and traffic from the gateway to the backend is plaintext HTTP *inside the service's trust boundary*. Only Pattern A (the router embedded in the application) keeps plaintext exclusively inside the application process. See [4.2](#42-deployment-patterns).

**Why.** In a typical financial organization, TLS is "opened" at several points along the way: TLS inspection proxies, WAFs, load balancers, API gateways, CDNs. At each such point the data is exposed, and any compromised TLS key or CA exposes all of the traffic. On top of that, an attacker who collects encrypted traffic today will be able to decrypt it in the future with a quantum computer (**harvest-now-decrypt-later, HNDL**). For insurance, health and pension data, which must remain confidential for decades, this threat is already relevant today.

**What the POC demonstrates.** The demo includes a MITM proxy that terminates TLS. It shows that at the MITM point:
- The attacker sees **only ciphertext** (even when TLS is completely broken).
- Any modification of a message is **detected and rejected** (AEAD).
- An attempt to impersonate the server is **rejected** thanks to pinning of the server identity fingerprint.

What the POC does **not** demonstrate: forward secrecy and protection against harvest-now-decrypt-later are properties **of the design** (ephemeral hybrid X25519 + ML-KEM-768 key exchange); no test demonstrates them.

**What it is not.** This layer **does not replace** post-quantum TLS. Hybrid key exchange in TLS 1.3 (`X25519MLKEM768`) is already supported in OpenSSL 3.5 and later, in leading browsers and in CDNs such as Cloudflare, and it should be enabled **regardless**. Our layer is **defense in depth** for the most sensitive flows, especially flows that pass through TLS termination points that are not fully under our control.

**Recommendation.**
1. Enable hybrid PQ TLS immediately wherever possible (small effort, broad benefit).
2. Advance `pqchannel` to a controlled pilot on 1–2 sensitive API flows, using the **PQ gateway** pattern (no code changes in the services).
3. Before production: an external protocol review, HSM/KMS integration, a shared session store, mutual client authentication and a proper rotation process. See [section 9](#9-roadmap-poc--pilot--production).

**Cost-benefit in brief:** the handshake adds about one RTT (once per session) and roughly 8–10 KB of traffic. The per-request overhead after the handshake is negligible: AES-GCM plus about 33% for base64 encoding. The main impact is operational rather than performance-related: WAF/DLP will not see the content, so inspection has to move to the gateway, after decryption (see [Risks](#10-risks-and-open-decisions)).

---

## 2. Problem statement

### 2.1 The HNDL threat and the "collapse of trust in TLS" threat

| Threat | Description | Why TLS alone is not enough |
|---|---|---|
| **HNDL** | Recording traffic today and decrypting it in 10–15 years, once a cryptographically relevant quantum computer (CRQC) exists | TLS with classical ECDHE only is breakable by a CRQC. It is enough for one segment of the chain (e.g. LB → backend) not to be upgraded |
| **TLS termination points** | TLS inspection, WAF, LB, API GW, CDN, service mesh | At each point the data is in plaintext, held in memory and sometimes in logs, and accessible to operations teams and vendors |
| **Compromised CA / mis-issued certificate** | An attacker holding a valid certificate for our domain | TLS will accept the certificate, but PQC-1 with pinning will reject it |
| **Theft of a TLS private key** | A key on a server, a LB or at a CDN provider | Enables active impersonation. Without FS, also retrospective decryption |
| **Client-side "middlebox"** | An enterprise proxy at a partner or business customer | We have no control over what it logs |

### 2.2 The principle

> **The assumption is that TLS can be broken on any segment. Confidentiality, integrity and server authentication must hold even then.**

Content encryption is therefore performed between two endpoints that we control: the SDK on the client side and the PQ gateway or the service on the server side. Trust in the server's identity rests on a **pinned fingerprint** distributed out-of-band, not on the Web PKI CA system.

### 2.3 Why hybrid PQ TLS as well (and why it is not enough on its own)

- **For:** `X25519MLKEM768` is already available in OpenSSL 3.5 (April 2025) and in browsers. Enabling it protects all traffic against HNDL **on the segment where it is active**, without development work.
- **Limitations:** (a) the protection only applies up to the next termination point. (b) Certificate signatures in the Web PKI are still classical, so there is no real PQ server authentication yet. (c) We do not control all intermediate components (legacy equipment, vendors).
- **Conclusion:** the two layers complement each other. **PQ TLS for everything, PQC-1 for the sensitive flows.**

---

## 3. Threat model

### 3.1 Assets

| # | Asset | Sensitivity | Required confidentiality lifetime |
|---|---|---|---|
| A1 | Content of API requests and responses (PII, medical, financial, legal) | Very high | 10–30+ years |
| A2 | The server's long-term identity keys (Ed25519 + ML-DSA-65) | Critical | Entire validity period plus rotation time |
| A3 | Session keys (AES-256-GCM, one per direction) | High | Session lifetime (FS) |
| A4 | Pinset / list of authorized fingerprints | Integrity-critical | Ongoing |
| A5 | Metadata (who talks to whom, volumes, timing) | Medium | – |
| A6 | Client identity keys (in the mutual-auth phase) | High | Certificate validity |

### 3.2 Adversaries

| Adversary | Capabilities | Example |
|---|---|---|
| **Passive HNDL** (nation-state) | Large-scale traffic recording and long-term storage. A CRQC in the future | Long-term espionage on policyholder data |
| **Active network MITM** | Interception, modification, injection, dropping, replay | Compromised proxy, ARP/DNS spoofing |
| **Holder of a TLS certificate / key** | Impersonation at the TLS level | Compromised CA, leaked LB key |
| **Insider at a TLS termination point** | Access to TLS plaintext and WAF/LB logs | Operations staff or a managed service provider |
| **Malicious client** | Sending hostile input, handshake flooding | DoS on ML-DSA signing |
| **Attacker on the server itself** | Code execution on the gateway / backend | **Out of scope** (see 3.3) |

### 3.3 In scope / out of scope

| Topic | Status | Note |
|---|---|---|
| Content confidentiality against any intermediary, including broken TLS | **In scope** | The core of the project |
| Content integrity, tamper detection | **In scope** | AES-GCM + AAD |
| Replay protection | **In scope** | Strictly increasing client→server seq, responses bound to the request seq, session TTL |
| Server authentication against an active MITM | **In scope** | Pinning + hybrid signature over the transcript |
| Forward secrecy | **In scope** | Ephemeral keys in every handshake. A property of the design; not demonstrated by a test |
| Client authentication | **POC: no. Production: in scope** | A gap in the POC. Today it relies on application-level authentication (OAuth etc.) |
| Hiding metadata (size, timing, addresses) | **Out of scope** | Padding may be considered in the future |
| Compromise of an endpoint (client or gateway) | **Out of scope** | Plaintext necessarily exists there. Handled by standard hardening |
| Side channels (timing / power) | **Partial** | Relies on the validated OpenSSL implementations |
| Volumetric DoS | **Partial** | Rate limiting in front of the gateway is required |
| Breaking both algorithms in a family (both X25519 and ML-KEM) | **Out of scope** | Handled by crypto-agility |

---

## 4. Target architecture

### 4.1 Logical components

```mermaid
flowchart LR
    subgraph Client["Client side"]
        APP["Business app"]
        SDK["pqchannel SDK<br/>PQClient(url, pinned_fingerprint)"]
        PINS["Pinset / trust anchor<br/>(signed manifest)"]
        APP --> SDK
        PINS -.-> SDK
    end

    subgraph Path["Untrusted path (TLS terminated here)"]
        PROXY["TLS inspection proxy"]
        WAF["WAF / LB / API GW"]
    end

    subgraph Server["Server trust zone"]
        GW["PQ Gateway<br/>POST /pqc/v1/handshake<br/>POST /pqc/v1/msg"]
        SS[("Session store<br/>(POC: memory, Prod: Redis)")]
        INSP["Post-decrypt inspection<br/>(WAF rules / DLP / schema)"]
        BE["Upstream backend<br/>(--upstream)"]
        GW <--> SS
        GW --> INSP --> BE
    end

    subgraph KM["Key management"]
        HSM["HSM / KMS<br/>Ed25519 + ML-DSA-65 identity"]
        REG["Key registry<br/>fingerprints, status, rotation"]
        SIEM["SIEM / monitoring"]
    end

    SDK == "HTTPS (any TLS) + PQC-1 ciphertext" ==> PROXY ==> WAF ==> GW
    HSM -. "sign transcript" .- GW
    REG -. "publish pinset" .-> PINS
    GW -. "events (no secrets)" .-> SIEM
```

| Component | In the POC | Target |
|---|---|---|
| `PQClient` (SDK) | Python, httpx | Python plus libraries for Java/.NET/Node according to the systems map. Option of a local agent (client-side sidecar) |
| PQ gateway | FastAPI, `--upstream`, or a router embedded in the application | Stateless multi-instance container behind a LB, with shared Redis |
| Session store | In memory | Redis/Valkey (cluster, TLS, ACL), with session keys encrypted at rest |
| Identity keys | Local files | HSM/KMS. Signing is performed inside the HSM (see 5.1) |
| Key registry | None | Internal service or signed repository (GitOps) of fingerprints and statuses |
| Post-decrypt inspection | None | WAF rules/schemas and DLP running in the gateway or immediately after it |
| Observability | Basic logs | OpenTelemetry metrics/traces → SIEM |

### 4.2 Deployment patterns

#### Pattern A — SDK embedded in the applications (true end-to-end)

```mermaid
flowchart LR
    C["Client app + PQClient"] == "PQC-1 over HTTPS" ==> LB["LB / WAF (TLS terminated)"] ==> S["Service app<br/>+ pqchannel FastAPI router"]
```

- **When:** new services, or services developed in-house in Python/FastAPI (the router can be mounted directly on the existing application).
- **Advantage:** plaintext exists only inside the application process.
- **Disadvantage:** requires code changes on both sides and libraries for every language.

#### Pattern B — PQ gateway / sidecar in front of an existing service (no code changes)

```mermaid
flowchart LR
    C["Client + PQClient"] == "PQC-1" ==> EDGE["Edge LB / WAF"] ==> GW["PQ Gateway<br/>(same host / pod / VLAN)"]
    GW -- "plain HTTP(S) on loopback / pod network" --> LEG["Existing service<br/>(unchanged)"]
```

- **When:** existing core systems (Java, .NET, mainframe via an API layer) that we do not want to touch.
- **What "end-to-end" covers:** in this pattern the PQC-1 protection is **client → gateway**. From the gateway to the backend the traffic is plaintext HTTP (or ordinary TLS) and is protected only by being inside the trust boundary.
- **The rule:** the gateway must sit **inside the service's trust boundary**: the same pod (sidecar), the same host or the same isolated VLAN. If there is any other network component between the gateway and the service, the end-to-end protection stops at the gateway.
- **This is what the POC implements today** (`--upstream`). Since v0.2 the gateway forwards only an explicit path/method allowlist to the upstream (see G8 in [9.1](#91-gaps-in-the-poc)).

#### Pattern C — Integration with the API gateway / service mesh

```mermaid
flowchart LR
    C["Client + PQClient"] == "PQC-1" ==> APIGW["Enterprise API Gateway<br/>(auth, quota, routing)"]
    APIGW == "PQC-1 passthrough<br/>(route by path /pqc/v1/*)" ==> PQGW["PQ Gateway pool"]
    PQGW --> MESH["Service mesh (mTLS, ideally PQ-hybrid)"] --> SVC1["Service 1"] & SVC2["Service 2"]
```

- The enterprise API gateway continues to perform routing, rate limiting and quotas by path, session_id and client id, **but does not see the content**.
- The PQ gateway decrypts and routes to the services through the mesh. It is recommended to enable an mTLS segment with hybrid PQ key exchange in the mesh as soon as the data plane (Envoy etc.) supports it.
- **Advanced alternative:** a plugin in the API gateway (Kong/Apigee/Envoy ext_proc) that performs the decryption itself. This saves a hop, but ties us to the vendor and puts session keys in a shared gateway. **Open decision** (see section 10).

#### Comparison

| Criterion | A: SDK | B: Gateway/Sidecar | C: API GW / Mesh |
|---|---|---|---|
| Server code changes | Yes (router) | No | No |
| Where plaintext exists | Only inside the application | Gateway and service within the same trust boundary | PQ GW and the internal mesh |
| Operational complexity | Low | Medium | High |
| Suitability for a pilot | Medium | **High** | Low (for the production phase) |

### 4.3 Sequence diagram: handshake and request

```mermaid
sequenceDiagram
    autonumber
    participant App as Client app
    participant SDK as PQClient
    participant MITM as TLS-terminating middlebox
    participant GW as PQ Gateway
    participant HSM as HSM/KMS
    participant BE as Upstream backend

    Note over SDK: pinned_fingerprint = SHA-256(Ed25519_pk || MLDSA65_pk)
    App->>SDK: request("POST", "/api/orders", json=...)
    SDK->>SDK: gen X25519 eph + ML-KEM-768 eph keypair, client_random
    SDK->>MITM: POST /pqc/v1/handshake ClientHello{ver, client_random, x25519_pk, mlkem_ek}
    MITM->>GW: (sees all public values, learns nothing secret)
    GW->>GW: gen X25519 eph, server_random, session_id
    GW->>GW: (ct, ss_mlkem) = ML-KEM.Encaps(mlkem_ek), ss_x25519 = DH
    GW->>GW: th = SHA-384(transcript)
    GW->>HSM: sign(th) with Ed25519 and ML-DSA-65
    HSM-->>GW: sig_ed25519, sig_mldsa
    GW->>GW: HKDF-SHA384(IKM=ss_mlkem||ss_x25519, salt=th) -> k_c2s, k_s2c
    GW-->>SDK: ServerHello{server_random, session_id, x25519_pk, mlkem_ct, identity_pks, hybrid_sig}
    SDK->>SDK: verify fingerprint(identity_pks) == pinned
    SDK->>SDK: verify BOTH signatures over th, else abort
    SDK->>SDK: ss_mlkem = Decaps(ct), derive k_c2s, k_s2c
    SDK->>MITM: POST /pqc/v1/msg {session_id, seq=1, AES-256-GCM(k_c2s, inner HTTP request)}
    MITM->>GW: (ciphertext only, tampering breaks GCM tag)
    GW->>GW: check seq > last_seq, AAD(session_id, seq, dir), decrypt
    GW->>BE: POST /api/orders (decrypted inner request)
    BE-->>GW: 200 {...}
    GW-->>SDK: {session_id, seq=1, AES-256-GCM(k_s2c, inner HTTP response)}
    SDK-->>App: response
```

### 4.4 Key architectural decisions (ADRs in brief)

| # | Decision | Rationale |
|---|---|---|
| ADR-1 | Application layer *inside* HTTPS, not a new transport protocol | Passes through every existing firewall/proxy with no infrastructure changes |
| ADR-2 | Hybrid (classical + PQ) for both the KEM and the signature | PQ algorithms are relatively young, and hybridization protects against a flaw in one of them. This is also the line taken by ANSSI/BSI and by TLS itself |
| ADR-3 | Level 3 (ML-KEM-768 / ML-DSA-65) rather than level 5 | A balance of performance and security, common in industry. CNSA 2.0 requires ML-KEM-1024/ML-DSA-87, so a "CNSA" suite is supported via crypto-agility (5.6) |
| ADR-4 | Pinning of the server identity, not the Web PKI | This is what neutralizes a compromised CA and active TLS inspection |
| ADR-5 | A single cryptographic dependency: `cryptography` on top of OpenSSL | A well-reviewed, widely used implementation, and no "home-grown" crypto at the primitive level |
| ADR-6 | A gateway that forwards a wrapped HTTP request | Enables Pattern B without code changes in the services |

> **Transparency note:** the primitives are standardized, but **the protocol composition (PQC-1) is our own**. This is the main risk, which is why an external review is a prerequisite for production (7.5). It is also worth examining alignment with existing standards: HPKE (RFC 9180) with a hybrid KEM, and Binary HTTP (RFC 9292) / Oblivious HTTP (RFC 9458) encoding for the inner request. See decision D-1.

### 4.5 Developer SDK layer

Besides the secure channel, the repository provides a developer-facing PQC primitives API, so that teams can adopt post-quantum cryptography in their own code without assembling primitives by hand:

- `pqchannel.kem` — key encapsulation; `pqchannel.sign` — signatures; `pqchannel.envelope` — encrypting a payload to a recipient's public key.
- Modes `off` | `hybrid` | `pq`, selected by configuration or environment variables (`PQC_MODE`, `PQC_KEM`, `PQC_SIG`), so the algorithm choice is a deployment decision rather than a code change (crypto-agility, 5.6).
- NIST known-answer tests (KAT) run in CI, and a benchmark script supports the measurements planned for the pilot (6.2).

Usage details and examples are in the README.

---

## 5. Key and identity management

### 5.1 Server identity keys in an HSM/KMS

- **Requirement:** the ML-DSA-65 key and the Ed25519 key are generated inside an HSM, are non-exportable, and the signature over the transcript hash is performed inside the HSM.
- **Market status:** ML-DSA support in HSMs and cloud KMSs is evolving. Some vendors already offer it in new firmware, others do not yet. **This must be checked with the organization's existing HSM vendor:** firmware version, support for ML-DSA-65 and for signing a digest (ML-DSA "external mu" / pre-hash), and certification status.
- **Performance:** each handshake requires one ML-DSA signature and one Ed25519 signature. With a network HSM, the round-trip to the HSM will dominate latency, so capacity (ops/sec) and connection pooling must be planned.
- **Interim alternative for the pilot:** if the HSM does not support ML-DSA, the key can be held in a secret manager (Vault/KMS envelope encryption) and loaded only into the gateway's memory, with frequent rotation and a documented exception. **Not acceptable for production** without information security approval.

### 5.2 Fingerprint distribution and pinning

In the POC the client receives a single `pinned_fingerprint` (SHA-256 over the public keys). For production a two-tier model is proposed:

```mermaid
flowchart TB
    ROOT["Offline root identity key<br/>(hybrid Ed25519+ML-DSA-65, in offline HSM)"]
    ROOT -- "signs" --> MAN["Signed pinset manifest<br/>{service, fingerprints[], status, not_after, version}"]
    MAN -- "distributed via" --> D1["App config / build artifact"]
    MAN -- "distributed via" --> D2["Internal key registry API"]
    MAN -- "distributed via" --> D3["MDM / config mgmt for partners"]
    D1 & D2 & D3 --> SDK["PQClient verifies manifest signature<br/>with pinned ROOT fingerprint"]
```

- The client pins the **root key** (rarely rotated) rather than the server key itself.
- The manifest contains **several** authorized fingerprints per service: the current one and the next one. This enables rotation without downtime.
- The manifest includes an increasing `version` and a `not_after`, as protection against re-serving an old manifest (rollback).
- **Simple alternative for the pilot:** a signed pinset file managed in Git and distributed with the configuration.

### 5.3 Rotation and revocation

| Event | Process | Time target |
|---|---|---|
| Planned rotation | (1) generate a new key in the HSM → (2) publish the new fingerprint in the manifest as `next` → (3) wait until all clients have updated → (4) switch the gateway to sign with the new key → (5) remove the old one | Every 12 months (proposed) |
| Suspected key leak | Immediate removal from the manifest, push an update, switch to `next`, terminate all active sessions (flush the session store) | Hours |
| Root leak | Emergency process: update applications and a new pin. This is why the root is kept offline | Days |
| Algorithm break | Switch to an alternative suite (5.6) | According to severity |

> Important: thanks to FS, a leak of the identity key **does not expose past traffic**. It only enables impersonation from that point on, until the key is revoked.

### 5.4 Key registry

A record per key: `key_id`, service/environment, algorithms, fingerprint, location (HSM slot / KMS ARN), status (`next`/`active`/`retiring`/`revoked`), creation and expiry dates, owner. The registry is also part of the **cryptographic inventory (Cryptographic Bill of Materials)** that regulators require (section 8).

### 5.5 Mutual authentication (clients)

The POC has no client authentication at the PQC-1 layer. Options for production:

| Option | Description | Advantages | Disadvantages |
|---|---|---|---|
| **M1: Hybrid client signature** | The client has an Ed25519+ML-DSA-65 key pair. After ServerHello it sends a `ClientFinished` with a signature over the transcript (or attaches it to the first `msg` message) | Full PQ authentication, similar to mTLS | Client key management (issuance, storage, revocation). +3.3 KB signature |
| **M2: Channel binding to an existing identity** | Derive an `exporter` from the key schedule and embed it in the OAuth/JWT token or in DPoP | Leverages existing IAM | The authentication itself is still classical |
| **M3: Per-client PSK** | A shared secret fed into HKDF | Simple, PQ-safe (symmetric) | Secret management does not scale |

**Recommendation:** M1 for system-to-system clients (B2B, partners, agencies), M2 for end-user applications. In all cases the authenticated `client_id` is bound to the session and passed to the backend in a signed internal header.

### 5.6 Crypto-agility and versioning

- **Protocol versioning:** a `version` field already exists in ClientHello, and the fixed cipher suite identifier is already part of the signed transcript in the POC. In production the client sends `supported_suites[]` and the server chooses. The choice is included in the transcript and signed, which prevents downgrade.
- **Proposed suites:**

| Suite | KEM | Signature | AEAD / KDF | Use |
|---|---|---|---|---|
| `PQC1-STD` (current) | X25519 + ML-KEM-768 | Ed25519 + ML-DSA-65 | AES-256-GCM / HKDF-SHA384 | Default |
| `PQC1-CNSA` | P-384 + ML-KEM-1024 | ECDSA-P384 + ML-DSA-87 | AES-256-GCM / HKDF-SHA384 | Systems that require CNSA 2.0 compliance or level 5 |
| `PQC1-SLH` (future) | As STD | SLH-DSA (FIPS 205) as a fallback | – | In case a weakness is found in the lattice family |

- **Rule:** no "open" negotiation. The list of permitted suites is defined in a central policy (manifest), and a client that offers only a revoked suite is rejected.
- **Update management:** library updates (`cryptography`/OpenSSL) go through the regular SCA pipeline and SBOM retention.

---

## 6. Scalability and high availability

### 6.1 Sizes and overhead

| Component | Size (bytes) |
|---|---|
| X25519 public key | 32 |
| ML-KEM-768 encapsulation key (`ek`) | 1,184 |
| ML-KEM-768 ciphertext | 1,088 |
| Ed25519 pk / sig | 32 / 64 |
| ML-DSA-65 public key | 1,952 |
| ML-DSA-65 signature | 3,309 |
| **ClientHello (raw)** | **≈1.25 KB** (≈1.7 KB as JSON+base64) |
| **ServerHello (raw)** | **≈6.5 KB** (≈8.7 KB as JSON+base64), including identity keys |
| Per-record overhead | 16-byte GCM tag, session_id and seq, plus ≈33% base64 |

**Production optimizations:** (a) do not send the full identity keys when the client already holds them: a `key_id` and fingerprint suffice, saving ≈2 KB. (b) Binary encoding (CBOR or `application/octet-stream`) instead of JSON+base64, saving about a quarter of the volume.

### 6.2 Computational cost (orders of magnitude)

| Operation | Order of magnitude (modern CPU, OpenSSL) |
|---|---|
| ML-KEM-768 keygen / encaps / decaps | Tens of microseconds each |
| X25519 | Tens of microseconds |
| ML-DSA-65 sign | Hundreds of microseconds (variable, due to rejection sampling) |
| ML-DSA-65 verify | ≈100 microseconds |
| AES-256-GCM (AES-NI) | GB/s, negligible |

**Implication:** a full handshake takes less than 1–2 ms of server CPU (without an HSM), meaning a single core handles thousands of handshakes per second. The expected bottlenecks are the **HSM** and the **round-trip**, not the CPU. *These figures are estimates only. In the pilot we run actual benchmarks on our own hardware (section 9); the repository's benchmark script (4.5) is the starting point.*

### 6.3 Session management: stateful vs. stateless

| Option | Description | Advantages | Disadvantages |
|---|---|---|---|
| **S1: Shared Redis** (recommended) | `session_id` → {encrypted session keys, last_seq_in, seq_out, expiry, client_id} | Any gateway instance can serve any request. Immediate revocation | Redis becomes a critical component and holds key material. Requires encryption at rest (envelope with KMS), TLS and ACLs |
| **S2: Sticky sessions** at the LB | Routing by `session_id` | Simple | An instance going down = sessions lost, and the client re-handshakes. Probably acceptable |
| **S3: Stateless ticket** | The gateway encrypts the session state under a ticket key and sends it to the client | No store | Seq replay protection requires server-side state, and the ticket key is another central secret |

**Recommendation:** S2 for the pilot (simple; the client knows how to re-handshake), and S1 for production.

### 6.4 Replay and concurrency

The POC enforces a **strictly increasing seq** on client→server records. This is strong, but a client sending several requests **in parallel** over the same session could get rejections, because the requests reach the gateway out of order. Since v0.2 the POC client serializes requests per client instance; for parallelism, use several clients (each with its own session). Options going forward:
1. A **sliding window** in the style of IPsec/DTLS: accept a seq within a window of N, with a bitmap of what has already been received.
2. An **SDK that orders** the sending (a queue per session, as v0.2 does) or opens several sessions in parallel (a pool).

**Recommendation:** a session pool in the SDK for the pilot, and a sliding window for production (requires updating the Redis state atomically, e.g. with a Lua script).

### 6.5 Session renewal and rekey

- **Session TTL** exists in the POC. A hard TTL (e.g. 1–8 hours) and an idle timeout are recommended.
- **Rekey:** after N records or T time, derive new keys: `k' = HKDF-Expand(k, "pqc1 rekey" || epoch)`. This adds FS within the session. Proposed limit: 2^24 records or one hour, whichever comes first. The nonce is deterministic from direction+seq, so there is no risk of nonce collision, but it is still advisable to limit the use of a single key.
- **Resumption:** to avoid a full handshake (8–10 KB and an HSM signature), the client can resume with a PSK derived from the previous session (`resumption_secret`) **together with** a fresh X25519+ML-KEM exchange, to preserve FS (similar to psk_dhe_ke in TLS 1.3). This saves the signature and the transmission of the identity keys.

### 6.6 Load balancing and availability

- The gateway is stateless (apart from the store) and deployed as N≥3 instances across two sites/AZs, with HPA based on CPU and handshake time.
- Health check: `/healthz` (exists in the POC, no crypto) and a readiness check that verifies access to the HSM and Redis.
- **Rate limiting** on `/pqc/v1/handshake` per IP/client: every handshake costs a signature, so it is a DoS vector. A cookie/puzzle under abnormal load is also recommended. Since v0.2 the POC has an in-process per-IP handshake rate limit, a `client_random` replay cache, and answers `503` rather than evicting live sessions when the session table is full; production still needs distributed rate limiting at the edge.
- **Fail-closed:** if the gateway is unavailable, there is **no fallback** to sending without PQC-1 for flows defined as sensitive. This is a business decision that needs approval (D-5).

---

## 7. Security operations

### 7.1 Logging without secrets

| May be logged | Must not be logged |
|---|---|
| `session_id` (or a hash of it), `client_id`, suite, version | Session keys, shared secrets, IKM |
| Handshake result and failure reason (code) | `client_random`/`server_random` together with material that allows reconstruction |
| seq, ciphertext size, latency | Inner request content (plaintext), `Authorization` headers |
| Fingerprint of the identity key in use | Private keys in any form |
| Path and method of the inner request (per policy) | Request/response body (unless there is an approved DLP policy) |

- Automated log scanning (unit tests and CI) that verifies no forbidden fields are present.
- Logging libraries are configured with a redaction filter at the gateway level.

### 7.2 Monitoring (metrics)

- `pqc_handshake_total{result}`: success / `bad_signature` / `fingerprint_mismatch` / `bad_version` / `malformed`
- `pqc_record_reject_total{reason}`: `aead_fail` (message modified), `replay`, `unknown_session`, `expired`
- `pqc_handshake_latency_seconds`, `pqc_hsm_sign_latency_seconds`, `pqc_active_sessions`
- `pqc_upstream_latency_seconds`, `pqc_upstream_errors_total`

### 7.3 Alerts (SIEM / SOC)

| Alert | Proposed trigger | Possible meaning |
|---|---|---|
| **Tamper detected** | `aead_fail` > 0 from the same source within a 5-minute window | Traffic modified in transit (MITM) or a bug |
| **Impersonation attempt** | `fingerprint_mismatch` reported by the SDK (telemetry) | Active MITM, an impersonating CA/proxy |
| **Replay** | `replay` > threshold | Replay or a concurrency problem |
| **Handshake flood** | Handshake rate above X times the baseline | DoS |
| **HSM degradation** | Latency or signing errors | Availability |
| **Downgrade** | A request with a revoked suite or version | Downgrade attempt or an outdated client |

> Every alert needs a SOC playbook. The SDK must report `fingerprint_mismatch` to a telemetry endpoint, because it is the most important event and the server does not see it at all.

### 7.4 Audit

- Every key operation (creation, rotation, revocation, manifest change) is recorded immutably (HSM audit log and signed Git).
- Four-eyes approval for every change to the pinset or the suite policy.
- Quarterly report: key inventory, suites in use, clients not yet updated.

### 7.5 Resilience testing and verification

| Activity | When | Who |
|---|---|---|
| **Protocol design review** of PQC-1, the key schedule and the transcript | Before the pilot | External cryptographer or a specialist consultancy |
| **Formal verification** (ProVerif / Tamarin) of the properties: confidentiality, server authentication, FS, downgrade resistance | In parallel with the pilot | Academic partner or vendor. Strongly recommended, because this is a bespoke protocol |
| **Pen-test** of the application and the gateway: fuzzing of JSON/fields, replay, MITM scenarios, DoS, bypass of the upstream path/method policy | Before production and annually | Red team or vendor |
| **Automated negative tests** in CI: corrupted ciphertext, old seq, one valid and one invalid signature, wrong fingerprint | Ongoing | Development team |
| **Security code review** and review of library usage (constant-time compare, key zeroization) | Before every release | AppSec |

**Upstream exposure:** the gateway forwards the path and method from the inner request to the upstream. A code review of v0.1 found that host-level SSRF via the inner path was **not** reproducible (httpx keeps the configured upstream host), but the gateway was an **open passthrough**: any anonymous client could reach any upstream path and method, dot-segments could escape the upstream base path, and client-controlled `X-Forwarded-For`/`X-Real-IP` headers were passed through. **Fixed in v0.2** with a path/method allowlist, path normalization and a header policy. In production, also block internal addresses at the network level (network policy) and never forward a client-supplied `Host`.

### 7.6 Validated implementations and FIPS

- **Principle:** no in-house implementation of primitives. The POC uses `cryptography` (**≥48**; version 46 has no ML-KEM/ML-DSA API, and 47 fails at runtime), which calls the ML-KEM/ML-DSA built into OpenSSL. For other languages: OpenSSL 3.5+ (Java via a suitable JCA provider or a recent JDK that supports ML-KEM/ML-DSA, .NET via the new PQC APIs, Go from `crypto/mlkem`). liboqs (Open Quantum Safe) is suitable for research and for algorithms not yet in OpenSSL, **less recommended for production**.
- **FIPS 140-3:** if the organization is bound by (or wants to align with) FIPS, it must verify that the OpenSSL FIPS provider module in the relevant version **has been certified (CMVP certificate) including ML-KEM/ML-DSA**, and that the library runs in FIPS mode. As of December 2026 this is an ongoing process for most vendors. Check the exact version in NIST's CMVP list before committing. Ed25519/X25519 are approved in FIPS 186-5 / SP 800-186, but their status in specific module certifications varies.
- **SBOM / CBOM:** document OpenSSL and `cryptography` versions in every image, and scan for CVEs.

---

## 8. Standards and regulation

> The information in this section was checked against public sources in December 2026. Full details are in the [Sources](#12-sources) section. Before presenting to a regulator, **verify the current status with the compliance department**, especially with respect to the Capital Market, Insurance and Savings Authority.

### 8.1 International standards

| Body | Document | Date | Key points |
|---|---|---|---|
| NIST | **FIPS 203** (ML-KEM), **FIPS 204** (ML-DSA), **FIPS 205** (SLH-DSA) | August 2024 | The first three final PQC standards. The POC uses 203 and 204 |
| NIST | **NIST IR 8547** – Transition to PQC Standards (final version) | October 2026 | Quantum-vulnerable public-key cryptography will be **deprecated after 2030** and **disallowed after 2035**. Deprecated means use may continue but the owners must accept the risk; disallowed means use is prohibited. Federal targets are mentioned: quantum-resistant key establishment in high-value systems by end of 2030 and signatures by end of 2031 |
| NSA | **CNSA 2.0** | 2022, with ongoing updates | Algorithms: AES-256, SHA-384/512, **ML-KEM-1024**, **ML-DSA-87**, LMS/XMSS for code signing. Browsers, servers and cloud services: "support & prefer" from 2025 and "exclusive" by 2033. New NSS acquisitions must be CNSA 2.0 compliant from 1 January 2027. Overall target (NSM-10): 2035 |
| EU (NIS Cooperation Group) | **Coordinated Implementation Roadmap for the Transition to PQC** | 23 June 2025 | By **end of 2026** all member states start the transition (inventory, national roadmap, pilots). By **2030** transition of high-risk use cases, including **finance** and critical infrastructure. By **2035** everything else, as far as feasible |
| IETF | Hybrid ML-KEM in TLS 1.3 (`X25519MLKEM768`), HPKE (RFC 9180), OHTTP (RFC 9458), BHTTP (RFC 9292) | Ongoing | Basis for future alignment of PQC-1 with standards (D-1) |
| OpenSSL | **OpenSSL 3.5** (LTS) | April 2025 | ML-KEM, ML-DSA and SLH-DSA built in. `X25519MLKEM768` as the TLS default. This is the basis of `cryptography` in the POC (which requires `cryptography>=48`) |

**POC compliance:** PQC-1 (ML-KEM-768 + ML-DSA-65) complies with FIPS 203/204 and with the NIST IR 8547 and EU timelines. **It is not CNSA 2.0 compliant** (which requires level 5). The `PQC1-CNSA` suite (5.6) is therefore proposed in case such compliance is required. For an Israeli financial institution CNSA 2.0 is not binding, but it is a good indication of the "upper bar".

### 8.2 Israel

| Body | Document | Date | Key points |
|---|---|---|---|
| **Israel National Cyber Directorate (INCD)** | *Organizational Cyber Readiness to the Post-Quantum Age* (Best Practices) | January 2022 | A recommendations document for organizations: preparation, inventory, planning. **Our search did not find a more recent binding INCD directive specific to PQC.** At Cyberweek (January 2026) the INCD CTO stated that the state intends to use regulation and its purchasing power to promote PQC |
| **Bank of Israel – Banking Supervision Department** | Letter *"Preparedness of the banking system for cyber risks arising from quantum computing capabilities"* (202501) | 7 January 2025 | Based on Proper Conduct of Banking Business Directive 364. Requires an **initial preparedness plan** within one year, discussion at board and management level, **mapping of encrypted information assets** (at rest, in transit to external parties and outside the organization), including algorithm, key length, owner and required confidentiality period, and identifying alternatives for systems that cannot be migrated |
| **Israel National Digital Agency** | Directive to government ministries | February 2025 | Systems mapping and threat assessment by end of 2025, and a requirement for PQC capabilities in new vendor contracts |
| **Ministry of Communications (sectoral cyber unit)** | Intelligence report *"Quantum Computers and Their Impact on Information Security"* | July 2025 | Recommendations: mapping, migration to NIST algorithms, requirements on cloud providers, AES-256, SHA-384/512 |
| **Capital Market, Insurance and Savings Authority** | — | — | **Our search found no public document dedicated to PQC.** The general cyber risk management directives for institutional bodies apply. However, the requirements of the Bank of Israel, the EU (finance as high-risk by 2030) and NIST are a reasonable indication of what to expect. **It is recommended to check with compliance whether a circular or draft has been published, and to prepare in advance** |
| INSS | Policy paper 2219, *"Quantum readiness" in national infrastructure* | November 2026 | Argues that mapping alone is not enough and recommends readiness tests at the service level. This project is exactly such a demonstration |

### 8.3 Implications for the project

1. **A cryptographic inventory** is a baseline requirement (Bank of Israel, EU, NIST). The key registry (5.4) and the documentation of the flows protected by PQC-1 contribute directly to this inventory.
2. **Finance = high risk** in the EU, with a 2030 target. The project makes it possible to show early, measurable progress on the sensitive flows.
3. **Crypto-agility** appears as an explicit requirement in all the documents, so the suites and the versioning mechanism (5.6) are part of the regulatory value and not merely a technical add-on.

---

## 9. Roadmap: POC → pilot → production

### 9.1 Gaps in the POC

| # | Gap | Production severity | Phase |
|---|---|---|---|
| G1 | In-memory session store | High | Pilot (sticky) → production (Redis) |
| G2 | No client authentication at the PQC-1 layer | High | Production |
| G3 | No rekey and no resumption | Medium | Production |
| G4 | Identity keys not in an HSM | **Critical** | Pilot (secret manager) → production (HSM) |
| G5 | Single fingerprint, no manifest and no rotation | High | Pilot |
| G6 | No suite negotiation | Medium | Pilot (field) → production (policy) |
| G7 | Rigid seq, problematic under concurrency | Medium | v0.2: client serializes requests (use several clients for parallelism). Pilot (pool) → production (window) |
| G8 | Open passthrough to the upstream: any anonymous client could reach any upstream path/method, dot-segment escape of the upstream base path, client-controlled `X-Forwarded-For`/`X-Real-IP` passed through. (Host-level SSRF via the inner path was not reproducible: httpx keeps the configured upstream host.) | **Critical** | **Fixed in v0.2** (path/method allowlist, path normalization, header policy) |
| G9 | No monitoring, metrics or alerts | High | Pilot |
| G10 | No external protocol review | **Critical** | Before an external pilot / production |
| G11 | Python-only SDK | High | Production (Java/.NET/Node as needed) |
| G12 | JSON+base64 and sending full identity keys | Low | Production |
| G13 | No rate limiting on the handshake | High | Partly addressed in v0.2 (in-process per-IP limit, see G19). Pilot: distributed rate limiting at the edge |
| G14 | No post-decrypt inspection (WAF/DLP are blind) | High | Pilot (decision) → production |
| G15 | No benchmarks or load tests | Medium | Pilot (benchmark script available, see 4.5) |
| G16 | Upstream cookie jar shared across all clients of the gateway | High | **Fixed in v0.2** |
| G17 | The SDK silently re-sent non-idempotent requests after an unauthenticated `401` (session expired), allowing duplicate execution | High | **Fixed in v0.2**: only GET/HEAD/OPTIONS are retried automatically; other methods raise `SessionExpiredError` |
| G18 | No request-size limits; payloads were decoded before the session lookup | Medium | **Fixed in v0.2** |
| G19 | A handshake flood could evict live sessions | Medium | **Fixed in v0.2**: `client_random` replay cache, per-IP handshake rate limit, `503` instead of evicting active sessions |
| G20 | Client not safe for parallel requests | Medium | **Fixed in v0.2**: requests are serialized per client; use several clients for parallelism |
| G21 | CI docker job hung after a successful run | Low | **Fixed** |

### 9.2 Phases

```mermaid
gantt
    dateFormat  YYYY-MM-DD
    title POC -> Pilot -> Production (indicative)
    section Phase 0
    POC + demo (done)                      :done, p0, 2026-11-15, 2026-12-10
    section Phase 1 Hardening
    Design review + ADRs                   :p1a, 2026-12-15, 3w
    External protocol review               :p1b, after p1a, 6w
    Gaps G4 G5 G9 G13 G15                  :p1c, 2026-12-22, 8w
    section Phase 2 Pilot
    Pilot on 1-2 internal flows (Pattern B):p2a, after p1c, 12w
    Formal verification (parallel)         :p2b, after p1b, 10w
    Pen-test                               :p2c, after p2a, 3w
    section Phase 3 Production
    HSM, Redis, mutual auth, rekey, SDKs   :p3a, after p2c, 16w
    Gradual rollout + runbooks             :p3b, after p3a, 12w
```

| Phase | Goals | Deliverables | Rough effort | Exit criterion |
|---|---|---|---|---|
| **0 – POC** (completed) | Proof of feasibility | Code, MITM demo, docker-compose, this document | – | The demo shows ciphertext only, tamper detection and impersonation rejection |
| **1 – Hardening and design** (≈2 months) | Close critical gaps, architecture approval | ADRs, formal protocol specification (spec document), signed manifest, metrics, distributed rate limit, benchmarks, commissioning the external review (upstream allowlist: done in v0.2) | 2–3 developers, 0.5 architect, 0.25 security ≈ **5–7 person-months** | Approval by the architecture forum and information security. No open critical findings in the review |
| **2 – Pilot** (≈3 months) | Real operation on 1–2 sensitive internal or B2B API flows, using Pattern B | Gateway deployment (≥2 instances, sticky), dashboards, SOC alerts, playbooks, performance report, pen-test | 2–3 developers, DevOps, SOC ≈ **6–9 person-months**, plus the cost of the external review and formal verification | SLO (e.g. p99 added latency < 20 ms for a typical request), zero secret leakage in logs, pen-test free of high findings |
| **3 – Production** (≈6–9 months) | Enterprise service | HSM, Redis HA, mutual auth (M1/M2), rekey/resumption, Java/.NET SDKs, Pattern C, rotation processes, regulatory documentation (inventory) | Platform team of 3–4 people ≈ **20–30 person-months** | Gradual expansion by sensitivity classification, with handover to BAU |

> **In parallel and throughout:** enable hybrid PQ TLS (`X25519MLKEM768`) at the edge, on LBs and on internal services wherever the infrastructure supports it. This is a separate, inexpensive effort that provides broad coverage.

### 9.3 Choosing pilot flows: criteria

1. Data that must remain confidential over the long term (medical, legal, long-term financial).
2. A path that passes through a TLS termination point not fully under our control (vendor, cloud, partner).
3. A small, known number of consumers (system-to-system), so that the SDK and pinset are easy to distribute.
4. Moderate volume: enough to measure, not critical enough to disrupt business activity.

---

## 10. Risks and open decisions

### 10.1 Risks

| # | Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|---|
| R1 | **Design flaw in a bespoke protocol** (PQC-1 is not a standard) | Medium | High | External review, formal verification, examining alignment with HPKE/OHTTP (D-1) |
| R2 | **WAF/DLP/IDS blind** to the content | High | Medium-high | Move inspection to a point after decryption (gateway), and coordinate early with information security |
| R3 | HSM does not support ML-DSA-65 | Medium | High | Early check with the vendor, a documented interim alternative, firmware upgrade planning |
| R4 | FIPS 140-3 compliance for modules with PQC not yet available in our version | Medium | Medium | Track CMVP, distinguish between "approved algorithm" and "certified module" in compliance documents |
| R5 | Mismanaged pinning causes an outage (lock-out) | Medium | High | Manifest with `next`, offline root, monitoring of pinset versions at clients, rotation drills |
| R6 | DoS via handshakes (expensive signing and HSM) | Medium | Medium | Rate limit (per-IP limit in v0.2), cookies, resumption, HSM capacity |
| R7 | Gateway as a single point of failure and a concentrated plaintext point | Medium | High | HA, hardening, placement inside the service's trust boundary, least privilege |
| R8 | Gateway used as an open proxy to the upstream (arbitrary paths/methods, header spoofing) | Low (after v0.2) | High | Path/method allowlist, path normalization and header policy (v0.2); network policy; never forward a client-supplied `Host` |
| R9 | Lack of PQ libraries in legacy languages (old Java, .NET Framework) | High | Medium | A local client-side "agent" pattern (sidecar), or a runtime upgrade |
| R10 | Cryptographic break of ML-KEM or ML-DSA | Low | High | Hybridization (X25519/Ed25519), crypto-agility, SLH-DSA suite |
| R11 | "PQ-safe" confusion with a regulator due to lack of documentation | Low | Medium | A mapping document against Bank of Israel/EU/NIST requirements, linked to the CBOM |
| R12 | Operational load and limited knowledge in the team | Medium | Medium | Training, runbooks, a dedicated platform team |

### 10.2 Open decisions

| # | Decision | Options | Initial recommendation | Owner |
|---|---|---|---|---|
| D-1 | **Bespoke protocol vs. alignment with a standard** | (a) continue with PQC-1 (b) move to HPKE with a hybrid KEM and BHTTP/OHTTP | Continue with PQC-1 in the pilot, and in parallel examine moving to (b) before production, because a standard reduces R1 | Architecture + security |
| D-2 | Session store model | sticky / Redis / tickets | Sticky in the pilot, Redis in production | Infrastructure |
| D-3 | Client authentication | M1 / M2 / M3 | M1 for B2B, M2 for end users | Security + IAM |
| D-4 | Gateway placement | sidecar / host / API-GW plugin | sidecar/host (Pattern B) | Architecture |
| D-5 | Failure behavior (fail-open/closed) | – | Fail-closed for classified flows | Business + security |
| D-6 | Security level | Level 3 only / also level 5 (CNSA) | Level 3 by default, with a CNSA suite available | Security |
| D-7 | Post-decrypt content inspection | WAF in the gateway / forward to an internal WAF / waive | Schema validation in the gateway and an internal WAF | Security |
| D-8 | HSM/KMS provider | on-prem HSM / cloud KMS / hybrid | According to the group's cloud policy | Infrastructure |
| D-9 | SDK language priority | Java / .NET / Node / Python | According to the pilot systems | Development |
| D-10 | Logging policy for inner paths and headers | Full / masked / none | Masked according to the privacy policy | Security + privacy |

---

## 11. Appendix: PQC-1 protocol details

### 11.1 Messages

**ClientHello** (`POST /pqc/v1/handshake`)
All binary fields are base64-encoded inside JSON (`pqchannel/protocol.py`).
```
{ v: "PQC-1", suite: "X25519MLKEM768_Ed25519MLDSA65_AES256GCM_SHA384",
  client_random (32B), x25519 (32B), mlkem768_ek (1184B) }
```

**ServerHello**
```
{ v, suite, server_random (32B), session_id (16 random bytes = 32 hex chars), x25519 (32B), mlkem768_ct (1088B),
  identity: { alg, ed25519 (32B), mldsa65 (1952B), fingerprint },
  signature: ed25519_sig (64B) || mldsa65_sig (3309B) }
# signature = Sign("PQC-1 server handshake signature\0" || transcript_hash), both must verify
```

**Record** (`POST /pqc/v1/msg`)
```
request : { session_id, seq, ct }   # ct = AES-256-GCM(k_c2s, nonce(c2s, seq), inner_request, AAD)
response: { session_id, seq, ct }   # same seq, k_s2c / nonce(s2c, seq)
errors  : 400 integrity_failure | 401 unknown_session (client re-handshakes) | 409 replay_detected
```

**Inner payload:** a wrapped HTTP request (`method`, `path`, `headers`, `body`) and a wrapped response (`status`, `headers`, `body`).

### 11.2 Key schedule

```
transcript_hash = SHA-384( len||canonical_json(ClientHello) || len||canonical_json(ServerHello-without-signature) )
ss_mlkem        = ML-KEM-768.Decaps / Encaps
ss_x25519       = X25519(eph_c, eph_s)
IKM             = ss_mlkem || ss_x25519
OKM (64B)       = HKDF-SHA384(IKM, salt = transcript_hash, info = "PQC-1 traffic keys v1")
k_c2s, k_s2c    = OKM[0:32], OKM[32:64]
nonce           = dir_prefix(4B: c2s=1, s2c=2) || seq (8B big-endian)   # never reused per key
AAD             = "PQC-1|" session_id "|" direction "|" seq
```

### 11.3 Security properties and their assumptions

| Property | Relies on |
|---|---|
| Confidentiality (including against a CRQC) | ML-KEM-768 **or** X25519 (it is enough for one of them to be secure against the relevant attacker) |
| Server authentication | Pinning + **both** signatures (Ed25519 **and** ML-DSA-65) over the transcript |
| Integrity and tamper prevention | AES-256-GCM + AAD |
| Anti-replay | Strictly increasing seq for client→server records; each response is bound to the exact request seq (same seq in the nonce and AAD); session TTL |
| Forward secrecy | Ephemeral KEM/DH keys, discarded at the end of the handshake. By design; not demonstrated by a test |
| Downgrade resistance | `version` and the cipher suite identifier are already included in the signed transcript in the POC (in production, also the negotiated suite list) |

**Points to check in the external review:** (1) inclusion of the identity fingerprint or public keys in the transcript. (2) Label separation in HKDF. (3) Error handling without an oracle (uniform error messages). (4) Zeroization of key material from memory (limited in Python). (5) The order of the IKM and the combination (concatenation) versus a proven combiner such as X-Wing's.

---

## 12. Sources

**International standards and regulation**
1. NIST — *NIST Releases First 3 Finalized Post-Quantum Encryption Standards* (FIPS 203/204/205), August 2024 — https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards
2. NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final) — https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
3. Help Net Security, *NIST starts the countdown to retire quantum-vulnerable encryption*, 28 Oct 2026 — https://www.helpnetsecurity.com/2026/10/28/nist-post-quantum-cryptography-migration-roadmap/
4. Cloud Security Alliance, *NIST IR 8547 Final: Post-Quantum Deadlines Become Vendor Requirements* — https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/
5. Encryption Consulting, *What is CNSA 2.0* (algorithms and timeline summary) — https://www.encryptionconsulting.com/education-center/what-is-cnsa-2-0/
6. European Commission, *A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography*, 23 Jun 2025 — https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography
7. ANSSI, *Roadmap for the transition to PQC* — https://cyber.gouv.fr/en/publications/jointly-led-international-publications/roadmap-for-the-transition-to-pqc/
8. heise online, *"Cryptocalypse": EU demands quantum-safe encryption – partly by 2030* — https://heise.de/-10456642
9. Telefónica, *EU post-quantum cryptography roadmap: is a timeline alone sufficient?* — https://www.telefonica.com/en/communication-room/blog/eu-post-quantum-cryptography-roadmap-timeline-sufficient/
10. OpenSSL, *OpenSSL 3.5 Final Release*, 8 Apr 2025 — https://openssl-library.org/post/2025-04-08-openssl-35-final-release
11. Help Net Security, *OpenSSL prepares for a quantum future with 3.5.0 release* — https://helpnetsecurity.com/2025/04/09/openssl-3-5-0-released

**Israel**

12. Bank of Israel, Banking Supervision Department, letter 202501, *Preparedness of the banking system for cyber risks arising from quantum computing capabilities*, 7 Jan 2025 — https://boi.org.il/media/sfbbtjvt/202501.pdf (English: https://boi.org.il/media/sm4f1ssu/202501en.pdf)
13. PostQuantum.com, summary of the Bank of Israel letter — https://postquantum.com/security-pqc/bank-of-israel-quantum-preparedness/
14. GSMA, *Post Quantum Government Initiatives by Country and Region* (including a reference to the 2022 INCD document) — https://www.gsma.com/newsroom/post-quantum-government-initiatives-by-country-and-region/
15. Jerusalem Post, remarks by the INCD CTO at Cyberweek, 28 Jan 2026 — https://jpost.com/business-and-innovation/tech-and-start-ups/article-884891
16. Ynet News, *Preparing for quantum computing threat, Israel ramps up encryption efforts* (Israel National Digital Agency directive), 19 Feb 2025 — https://www.ynetnews.com/business/article/h1srzlgqkl
17. Ministry of Communications, *Intelligence Report – Quantum Computers and Their Impact on Information Security*, July 2025 — https://www.gov.il/BlobFolder/reports/08072025_3/en/Intelligence%20Report%20%E2%80%93%20Quantum%20Computers%20and%20Their%20Impact%20on%20Information%20Security.pdf
18. INSS, paper 2219, *"Quantum readiness" in national infrastructure: from vendor claims to service-level proof* (Hebrew), November 2026 — https://www.inss.org.il/he/?p=143022

**Relevant IETF standards:** RFC 9180 (HPKE), RFC 9292 (Binary HTTP), RFC 9458 (Oblivious HTTP), draft-ietf-tls-ecdhe-mlkem (Hybrid ML-KEM in TLS 1.3).

> **Note:** regarding the Capital Market, Insurance and Savings Authority and the Israel National Cyber Directorate (beyond the 2022 document), no recent dedicated PQC guidance was found in a public search. Verify with compliance before presenting.
