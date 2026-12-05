# pq-secure-channel: prior art, overlap and build-vs-adopt

*Research date: 3–4 December 2026. Every factual claim cites a source `[Sn]` from the Sources section. Statements marked **(assessment)** are my own reasoning, not sourced facts. "n/v" means I did not verify it.*

## 0. TL;DR

1. **Almost every building block already exists, and most of it ships in the library this project already depends on.** pyca/`cryptography` 47–49 (April–June 2026) provides ML-KEM and ML-DSA [S41][S43]. It also provides **HPKE (RFC 9180) with `MLKEM768_X25519` (X-Wing), `MLKEM768`, `MLKEM1024_P384` and classical X25519 KEMs** [S42]. The project's hand-rolled pieces largely re-implement this with custom labels: `kem.py`'s "X-Wing style" combiner and `envelope.py`'s "HPKE-like" construction. Because of those labels, they do not interoperate with anything else.
2. **The standard equivalent of PQC-1 (an app-layer E2E channel over HTTPS that survives TLS termination, plus a gateway in front of existing services) is Oblivious HTTP (RFC 9458) + Binary HTTP + HPKE** [S29]. The PQ part is HPKE with the X-Wing / ML-KEM KEMs from `draft-ietf-hpke-pq` [S27][S28]. Production gateways exist: the `ohttp-gateway` Rust crate 1.0.2 [S32], Cloudflare OHTTP Gateway (closed beta, October 2026) [S31], and Apple's swift-nio-oblivious-http [S33]. None of these advertises PQ HPKE out of the box in the sources checked.
3. **PQ at the transport layer is now the default nearly everywhere.** It covers OpenSSL 3.5 LTS [S1][S2], Go [S6], Chrome/BoringSSL [S5], nginx [S14], HAProxy [S15], Envoy [S16], AWS/GCP/Azure load balancers [S17][S18][S19], Cloudflare [S20], OpenSSH 10 [S24] and JDK [S11][S12]. It does **not** survive TLS termination, though, and cloud load balancers often apply PQ only on the client→edge leg [S18][S19]. That gap is the only real reason to exist for the PQC-1 idea.
4. **Recommendation (assessment): adopt, then build a thin layer.** For part (b), keep the developer-experience layer (config modes, named exceptions, KATs, size tables, quick start) and swap its internals for pyca HPKE / ML-KEM / ML-DSA. For part (a), replace the custom PQC-1 wire protocol with OHTTP/BHTTP over HPKE (X-Wing), and sign the gateway key config with ML-DSA (RFC 9964 JWS). Keep a session-based handshake only if per-session forward secrecy is a hard requirement, and then get it externally reviewed.

---

## 1. Landscape by layer

### 1.1 Transport-layer PQ (hybrid TLS, SSH, IPsec, WireGuard)

| Component | Status (late 2026) | Src |
|---|---|---|
| IETF | **RFC 10024** (Aug 2026) defines X25519MLKEM768 (0x11EC, *Recommended*), SecP256r1MLKEM768 and SecP384r1MLKEM1024 for TLS 1.3 | [S4] |
| OpenSSL 3.5 (LTS to April 2030) | ML-KEM, ML-DSA, SLH-DSA. Default TLS keyshares are X25519MLKEM768 + X25519 | [S1][S2] |
| OpenSSL FIPS Provider | **CMVP #5586**, validated 13 Nov 2026, includes ML-KEM, ML-DSA and SLH-DSA | [S3] |
| BoringSSL / Chrome | Chrome 131 switched to ML-KEM hybrid (0x11EC), implemented in BoringSSL | [S5] |
| Go `crypto/tls` | Default order starts X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024. Toggles are `tlsmlkem` and `tlssecpmlkem` GODEBUG | [S6][S7] |
| Java | ML-KEM/ML-DSA since JDK 24 (JEP 496/497), backports to 21/17 expected Oct 2026. Hybrid TLS is JEP 527 (Candidate, X25519MLKEM768 on by default), with JDK 27 / LTS backports on the roadmap | [S11][S12] |
| .NET 10 | `MLKem`, `MLDsa`, `SlhDsa` (exp.) and `CompositeMLDsa` (exp.). Needs OpenSSL 3.5 on Linux or a Windows 11 update. The blog does not cover hybrid TLS key exchange | [S13] |
| nginx | Uses OpenSSL 3.5 via `ssl_ecdh_curve X25519MLKEM768:…`. Not available on Debian 12 or Ubuntu 22.04/24.04 (OpenSSL 3.0) | [S14] |
| HAProxy | Needs the AWS-LC build: Enterprise 3.2+ / Community 3.3+ (Performance Packages). X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | [S15] |
| Envoy | X25519MLKEM768 works in BoringSSL builds (incl. FIPS) as tested by Consul 2.1 | [S16] |
| AWS ALB/NLB | Opt-in PQ-TLS policies (Nov 2025) | [S17] |
| GCP LBs | X25519MLKEM768 on by default, **frontend only** (not LB→backend) | [S18] |
| Azure Front Door | Hybrid PQ key-exchange policies GA (Nov 2026), **client-to-edge only** | [S19] |
| Cloudflare | PQ to origins by default via Automatic Key Exchange. Origin PQ support is about 12.8% | [S20] |
| Cloudflare SASE | WARP, Tunnel and Appliance use hybrid ML-KEM. IPsec per the IKEv2 ML-KEM draft is in beta | [S21] |
| KMS | AWS KMS ML-DSA-44/65/87 (June 2025). GCP Cloud KMS ML-KEM-768/1024 + **X-Wing** (Preview, Oct 2025) | [S22][S23] |
| SSH | OpenSSH 10.0 defaults to `mlkem768x25519-sha256`, and 10.1 warns on non-PQ key exchange | [S24] |
| IPsec | `draft-ietf-ipsecme-ikev2-mlkem-09` (July 2026) builds on RFC 9370 multiple key exchanges | [S25] |
| WireGuard | Rosenpass (Classic McEliece, formally verified, refreshes keys about every 2 min), integrated in NetBird | [S26] |

**Implication (assessment).** "Harvest-now-decrypt-later" against *passive* capture is solved on every hop where PQ TLS is enabled. PQC-1 adds value only where an intermediary *legitimately* terminates TLS and must not see plaintext: WAF/TLS inspection, CDN, LB with a non-PQ backend leg, mis-issued certificates. This is exactly OHTTP's design space.

### 1.2 Application/message-layer standards

| Item | Status | Src |
|---|---|---|
| HPKE PQ KEMs (`draft-ietf-hpke-pq-05`) | HPKE WG document (July 2026). Defines ML-KEM-512/768/1024 plus hybrids MLKEM768-P256, **MLKEM768-X25519**, MLKEM1024-P384 | [S27] |
| X-Wing (`draft-connolly-cfrg-xwing-kem-11`) | Independent submission (Sept 2026). Requested HPKE KEM ID 0x647a and TLS group 0x647a, not yet IANA-assigned | [S28] |
| Go `crypto/hpke` (Go 1.26) | MLKEM768X25519 ("a.k.a. X-Wing", 0x647a), MLKEM768-P256, MLKEM1024-P384, ML-KEM-768/1024 | [S7][S8] |
| pyca `cryptography` HPKE | `Suite(KEM.MLKEM768_X25519, KDF…, AEAD.AES_256_GCM)`, plus `MLKEM768`, `MLKEM1024_P384`, X25519/P-curves | [S42] |
| Apple CryptoKit | `XWingMLKEM768X25519` keys usable with HPKE | [S58] |
| libsodium ≥1.0.22 | High-level `crypto_kem_*` **is X-Wing** | [S52] |
| Botan 3.14 (Nov 2026) | Adds HPKE (RFC 9180). X-Wing not mentioned | [S53] |
| Node.js | WebCrypto ML-KEM/ML-DSA since v24.7.0. Hybrid KEMs incl. `MLKEM768-X25519` since v26.10.0 (needs OpenSSL 3.5) | [S51] |
| **OHTTP (RFC 9458)** | Encapsulates HTTP requests/responses with HPKE to a gateway's published key config | [S29] |
| Chunked OHTTP | `draft-ietf-ohai-chunked-ohttp-08` (Feb 2026), for streaming/large bodies | [S30] |
| OHTTP gateways | `ohttp-gateway` (Rust) 1.0.2: key rotation, allowlists, rate limits, Prometheus, Docker [S32]. Cloudflare OHTTP Gateway, closed beta Oct 2026 [S31]. swift-nio-oblivious-http (used by Apple PCC) [S33]. **None states PQ HPKE support** in these sources | [S31][S32][S33] |
| JOSE/COSE signatures | **RFC 9964** (May 2026): ML-DSA-44/65/87 in JWS/COSE, AKP key type, seed-only private keys | [S34] |
| JOSE encryption | `draft-ietf-jose-hpke-encrypt-22` is in the RFC Editor queue [S35]. `draft-ietf-jose-hpke-pq-pqt-02` (Oct 2026) adds MLKEM768-X25519 etc. to JOSE HPKE [S36]. The older `jose-pqc-kem` draft was replaced by `cose-pqc-kem` [S37] | [S35][S36][S37] |
| MLS | `draft-ietf-mls-pq-ciphersuites-06` (July 2026): 11 suites, hybrid and pure ML-KEM, three with ML-DSA | [S38] |
| Signal | PQXDH, then **SPQR / Triple Ratchet** (Oct 2025) | [S39] |
| Apple iMessage PQ3 | Kyber + P-256 hybrid with periodic PQ rekeying (Feb 2024) | [S40] |

### 1.3 Developer libraries

| Library | PQ status | Hybrid | Notes | Src |
|---|---|---|---|---|
| **pyca/cryptography** | ML-KEM/ML-DSA in 47.0.0 (AWS-LC/BoringSSL only), then OpenSSL 3.5+ from 48.0.0. 49.0.0 adds ML-DSA X.509 and `sign_mu` | HPKE X-Wing, ML-KEM-1024+P-384 | API mirrors existing primitives, e.g. `MLKEM768PrivateKey.generate()`, `encapsulate()` | [S41][S42][S43] |
| liboqs / liboqs-python | liboqs 0.16.0 (July 2026), liboqs-python 0.16.0.2 (Oct 2026), MIT, PQCA/Linux Foundation | No hybrid KEM API | README: "WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY IN A PRODUCTION ENVIRONMENT" | [S44][S45][S46] |
| AWS-LC | ML-KEM in FIPS boundary: **CMVP #5298** (June 2026) lists ML-KEM, *not* ML-DSA | s2n hybrid TLS | Backend for pyca 47 and HAProxy | [S47][S48] |
| Go stdlib | `crypto/mlkem` (768/1024), `mlkemtest` derandomized KATs, `crypto/hpke` | Yes | Go FIPS module v1.26.0 **CMVP #5581** incl. ML-KEM + ML-DSA, ships in Go 1.26.12 | [S7][S9][S10] |
| Bouncy Castle | Broad PQC. 1.82 adds ML-DSA TLS client auth (exp.) and composite sigs draft-07 | n/v | FIPS status for PQ not stated | [S49] |
| Google Tink | ML-DSA/SLH-DSA in C++/Go. ML-KEM KEM API "under development". Hybrid HPKE planned per Cloud KMS blog | Planned | Not usable for PQ in Python today | [S50][S23] |
| wolfSSL/wolfCrypt | ML-KEM, ML-DSA, SLH-DSA. New FIPS 140-3 cert with PQC **in process** (Feb 2026) | TLS hybrid | Commercial/GPL | [S54] |
| PQShield PQCryptoLib-Core | **CMVP #5587** (Nov 2026), ML-KEM + ML-DSA | n/v | Commercial | [S64] |
| PQClean | Retired, archive planned July 2026. Use PQ Code Package instead | — | Do not depend on it | [S55] |
| kyber-py / dilithium-py | "Under no circumstances should this be used for cryptographic applications", not constant time | — | Education only | [S56] |
| xwing-kem (PyPI) | 0.2.0 Beta, pre-1.0, wraps pyca | X-Wing | Single maintainer | [S57] |

### 1.4 Commercial platforms

| Vendor/product | What it is | Overlap with us | Src |
|---|---|---|---|
| QuSecure **QuProtect R3** | Recon (traffic-based inventory/CBOM), Resilience (PQ-TLS 1.3 / PQ-mTLS encryptors as sidecars or gateways, policy-driven algorithm switch "without code changes"), Reporting. ML-KEM, ML-DSA, X25519MLKEM768, FIPS mode | **High for the gateway/no-code idea**, but network-layer TLS, so it terminates TLS itself and is not E2E through other terminators | [S59][S60] |
| IBM Quantum Safe (Oct 2026) | Explorer (code scan, CBOM), Cryptography Manager (estate inventory), **Quantum Safe Proxy** (mediates legacy↔PQ without refactoring) | Medium: the proxy model | [S61] |
| SandboxAQ AQtive Guard | Discovery, policy, "live remediation" without rewriting apps (preview), crypto-agility | Low/medium: inventory and governance | [S62] |
| Quantum Xchange Phio TX | Overlay out-of-band key delivery, PQC/QKD/QRNG under one policy, switch methods without downtime | Medium: agility overlay | [S63] |
| Thales Luna / Entrust nShield / Utimaco uTrust / Keyfactor | HSM firmware with ML-KEM + ML-DSA; Keyfactor EJBCA/SignServer PQ certs (per PKIC matrix, now archived) | Key storage and PKI for the gateway identity | [S65] |
| Israeli: **Q.security** ($11.5M seed, Nov 2026), **QIZ Security** ($17M seed) | AI-driven PQC remediation and crypto-governance and inventory platforms | Complementary (inventory), no channel | [S66][S67] |

### 1.5 Israel-specific guidance

- **Bank of Israel, Supervisor of Banks letter (7 Jan 2025, under Directive 364).** Mandatory inventory of encrypted assets, incl. HNDL horizon and asymmetric in-transit links with external parties. A board-discussed initial preparedness plan is due within one year. Supply-chain requirements apply. **No specific algorithm is mandated**; it refers to NIST standardization [S69].
- **INCD.** "Organizational Cyber Readiness to the Post-Quantum Age" best practices (Jan 2022): plan, build a crypto inventory, add PQC to contracts [S70].
- **National Digital Agency directive (2025).** Government bodies must complete a threat assessment by end-2025 and require PQC in new vendor contracts [S71].
- **Ministry of Communications sector cyber unit report (July 2025).** Recommends ML-KEM, ML-DSA (also FALCON, SPHINCS+) and AES-256, and considering SHA-384/512 [S72].
- **Israeli PQ Communications Consortium (Aug 2026).** Led by Allot, Israel Innovation Authority–backed, telecom-focused [S68].
- **INSS (29 Nov 2026).** Calls for regulators to move from "mapping" to **service-level proof**: integration testing, re-evaluation after changes, and controlled rollback rules [S73].
- **Capital Market, Insurance and Savings Authority.** My searches found **no public PQC-specific circular** (absence of evidence, not proof). The BoI letter is formally for banks and payment providers. For an insurance/finance group it is the de-facto benchmark **(assessment)**.

None of these documents prescribes an app-layer E2E channel, hybrid mode or a particular library. All of them emphasise inventory, planning, vendor requirements and (INSS) demonstrable service-level readiness **(assessment, from [S69]–[S73])**.

---

## 2. Overlap matrix

Legend: **Y** = yes; **P** = partial or with conditions; **N** = no; **n/v** = not verified. Columns, in order:
- **Hyb KEM**: PQ hybrid KEM.
- **PQ sig**: PQ signatures.
- **E2E**: survives TLS termination (app-layer E2E).
- **Gw**: gateway / no-code-change deployment.
- **API**: simple KEM/sign/envelope API.
- **Modes**: off/hybrid/pq config modes.
- **KAT**: NIST KAT tests.
- **FIPS**: FIPS 140-3 validated module with PQ.
- **Lang**: languages.
- **Lic/Mat**: license / maturity.

| Solution | Hyb KEM | PQ sig | E2E | Gw | API | Modes | KAT | FIPS | Lang | Lic/Mat |
|---|---|---|---|---|---|---|---|---|---|---|
| **This project (pqchannel 0.1.0)** | Y (custom combiner) | Y (Ed25519+ML-DSA-65) | Y | Y (FastAPI gateway) | Y | Y (env/file) | Y (ACVP JSON) | N (inherits from pyca backend) | Python | MIT, POC, unreviewed |
| PQ hybrid TLS (OpenSSL 3.5, nginx, HAProxy, Envoy) [S1][S14][S15][S16] | Y | P (certs; Web PKI ML-DSA not deployed) | **N** | Y (config only) | N | P (group lists) | via lib | Y (OpenSSL #5586) [S3] | any | Apache-2.0 etc., production |
| Cloud LBs / CDN (AWS, GCP, Azure, Cloudflare) [S17]–[S20] | Y | N | **N** (often edge-only [S18][S19]) | Y | N | P (policy) | n/v | n/v | — | managed, GA |
| **OHTTP RFC 9458 + HPKE-PQ (X-Wing)** [S27][S29] | Y | N (key config may be signed, e.g. RFC 9964) | **Y** | Y (gateway role) | P | P (KEM ID per key config) | via HPKE libs | via lib | Rust, Go, Swift, Python (assembly needed) | IETF RFC + WG draft |
| ohttp-gateway (Rust) [S32] | n/v (HPKE via `ohttp` crate) | N | Y | Y | N | N | n/v | N | Rust | 1.0.2 |
| Cloudflare OHTTP Gateway [S31] | not stated | N | Y | Y (managed) | N | N | n/v | n/v | — | closed beta |
| **pyca/cryptography ≥47/48/49** [S41][S42] | **Y (HPKE X-Wing)** | Y (ML-DSA) | N (library) | N | **Y** (HPKE one-shot, KEM, sign) | N | n/v | P (only when built on a validated backend; assessment) | Python | Apache/BSD, production |
| Go 1.26 stdlib [S6]–[S10] | Y (hpke, tls) | Y (via FIPS module) | N | N | Y | P (GODEBUG) | Y (`mlkemtest`) | **Y #5581** [S9] | Go | BSD, production |
| liboqs + liboqs-python [S44]–[S46] | N (components only) | Y | N | N | Y | N | Y (in liboqs; n/v for py) | N | C, Py, Go, Java… | MIT, "not for production" |
| AWS-LC [S47][S48] | Y (TLS) | Y (non-FIPS) | N | N | P | N | n/v | **P #5298 (ML-KEM only)** | C (+ bindings) | Apache-2.0, production |
| OpenSSL 3.5 library [S1][S3] | Y (TLS, MLX-KEM) | Y | N | N | P (EVP) | N | n/v | **Y #5586** | C | Apache-2.0, LTS to 2030 |
| JDK 24+/JEP 527 [S11][S12] | Y (TLS, roadmap) | Y | N | N | P (JCA) | P (`jdk.tls.namedGroups`) | n/v | n/v | Java | GPLv2+CE |
| .NET 10 [S13] | N (not stated) | Y | N | N | Y | N | n/v | via OS (n/v) | C# | MIT |
| Node.js 24.7+/26.10 [S51] | Y (MLKEM768-X25519) | Y | N | N | Y (WebCrypto) | N | n/v | n/v | JS | MIT |
| libsodium 1.0.22 [S52] | **Y (X-Wing default)** | N | N | N | **Y** | N | n/v | N | C + many bindings | ISC |
| Botan 3.14 [S53] | Y (TLS) + HPKE | Y | N | N | P | N | n/v | N | C++/Py | BSD |
| Bouncy Castle 1.82 [S49] | n/v | Y | N | N | P | N | n/v | n/v | Java, C# | MIT |
| Tink [S50] | planned | Y (C++/Go) | N | N | **Y** (design goal) | P (keysets) | n/v | N | C++/Go/Java/Py | Apache-2.0, PQ incomplete |
| wolfCrypt [S54] | Y | Y | N | N | P | N | n/v | in process | C, Java (JCE) | GPL/commercial |
| PQShield PQCryptoLib [S64] | n/v | Y | N | N | n/v | N | n/v | **Y #5587** | C | commercial |
| JOSE/COSE (RFC 9964 + JOSE HPKE drafts) [S34]–[S36] | Y (draft) | **Y (RFC)** | Y (object-level) | N | Y (via JOSE libs) | N | n/v | via lib | many | RFC + drafts |
| MLS PQ / Signal SPQR / iMessage PQ3 [S38]–[S40] | Y | P | Y (messaging) | N | N | N | n/v | n/v | various | messaging-specific |
| QuSecure QuProtect R3 [S59] | Y | Y | **N** (terminates TLS) | **Y** | N | **Y (policy orchestrator)** | n/v | "FIPS mode" (claim) | — | commercial |
| IBM Quantum Safe Proxy [S61] | n/v | n/v | N | Y | N | n/v | n/v | n/v | — | commercial |
| Quantum Xchange Phio TX [S63] | Y (claim) | n/v | P (OOB keys) | Y | N | Y (switch methods) | n/v | vendor claim | — | commercial |
| HSMs (Thales/Entrust/Utimaco) [S65] | — | Y | — | — | — | — | — | per-model | PKCS#11 | commercial |

---

## 3. Closest existing equivalents

1. **For PQC-1 (the channel): OHTTP (RFC 9458) + Binary HTTP + HPKE with MLKEM768-X25519.** It does exactly what PQC-1 does at the HTTP level. The client encrypts the request to a gateway's public key, TLS intermediaries see only ciphertext, and the gateway decrypts and forwards to an unchanged backend [S29]. Production gateways exist [S32], plus a managed one [S31]. PQ HPKE KEMs ship in Go, pyca, CryptoKit and libsodium [S8][S42][S58][S52].
   - **Differences (assessment):** OHTTP is per-message (no handshake round-trip, no session state on the gateway). PQC-1 is session-based with ephemeral keys.
   - **Forward secrecy:** OHTTP gives FS for the *response* only. A request is exposed if the gateway's HPKE private key leaks, so you mitigate with short-lived, rotated key configs [S32].
   - **Server identity:** OHTTP authenticates the server implicitly (only the private-key holder can decrypt). PQC-1 uses explicit hybrid signatures over the handshake. Signing the key config with ML-DSA (RFC 9964 JWS [S34]) and pinning that signer gives equivalent authenticity.
2. **For "PQ gateway, no code change": QuSecure QuProtect R3 encryptors and IBM Quantum Safe Proxy** [S59][S61]. These are commercial PQ-TLS proxies with policy-driven algorithm agility. They work at the network/TLS layer, so they **do not** keep data encrypted across a third-party TLS terminator the way PQC-1/OHTTP does.
3. **For the developer package (part b):**
   - **pyca/cryptography ≥49** covers almost every primitive: ML-KEM, ML-DSA, HPKE with X-Wing/ML-KEM/X25519 KEMs, AES-GCM [S41][S42].
   - **libsodium** is the closest in *API philosophy*: one `crypto_kem_*` with a safe hybrid default [S52].
   - **Tink** is the closest in *crypto-agility via configuration* (keysets), but its PQ KEM support is unfinished [S50].
   - **liboqs-python** covers many algorithms but has no hybrid and is explicitly not for production [S44][S46].
4. **For object-level crypto:** JOSE/COSE with ML-DSA (RFC 9964) and JOSE-HPKE with PQ/T KEMs [S34][S35][S36]. These are the interoperable formats for "sign/verify" and "envelope" outputs that other teams (Java/.NET/Node) can consume.

---

## 4. Build vs adopt: recommendation

**Overall: adopt standards and vetted libraries, and build only a thin integration/DX layer (assessment).**

### Part (b): developer PQC package
- **Replace `kem.py`'s custom hybrid combiner** (`SHA3-256(label || ss_mlkem || ss_x25519 || ct_x || pk_x)` with a project-specific label) with **pyca's `KEM.MLKEM768_X25519` (X-Wing)**. Use `KEM.MLKEM768` for `pq` mode and `KEM.X25519` for `off` mode [S42].
  - Today's outputs are "X-Wing style" but not X-Wing, so no Go/Swift/libsodium/Node peer can decrypt them **(assessment)**.
- **Replace `envelope.py`'s "HPKE-like" construction** with `cryptography.hazmat.primitives.hpke.Suite(..., AEAD.AES_256_GCM)` [S42]. Envelopes then interoperate with Go `crypto/hpke` [S8], CryptoKit [S58], Botan [S53] and future JOSE-HPKE [S35][S36].
  - Hand-rolled KDF/nonce/AAD layout is the part most likely to draw review findings **(assessment)**.
- **Signatures.** Keep ML-DSA-65 (+ optional Ed25519 composite). Add a **JWS/COSE serialization per RFC 9964** so outputs are standard [S34].
- **Keep what is actually yours:** the `off|hybrid|pq` resolution from args/env/file, named exceptions, size tables, KAT runner, benchmarks and the 5-minute quick start. Nothing surveyed offers env/config-switchable PQ modes in a Python library: pyca has no mode concept, Tink is incomplete, liboqs has no hybrid [S42][S50][S44].
- **Fix the dependency floor.** `pyproject.toml` declares `cryptography>=46`, but ML-KEM/ML-DSA appeared in 47 (AWS-LC/BoringSSL only) and OpenSSL support came in 48 [S41]. Pin `>=49` (HPKE `enc_length`, ML-DSA X.509) **(assessment)**.
- **FIPS story.** No Python package is itself validated. Production deployments needing FIPS should run pyca against a validated backend, i.e. OpenSSL 3.5 FIPS provider #5586 [S3] or AWS-LC (#5298 covers ML-KEM only [S48]). Document that explicitly. Do not claim "FIPS" for the wrapper **(assessment)**.
- **Do not wrap liboqs** for production: upstream says not to use it in production [S44]. Use it only for optional, non-standard algorithms.

### Part (a): secure channel / PQ gateway
- **Before building, establish whether PQ TLS on every hop is enough.** That means enabling X25519MLKEM768 on LB→backend legs, nginx/HAProxy/Envoy, and Java/.NET clients [S1][S6][S12][S14][S15][S16]. If the threat model is only HNDL against passive capture, this is cheaper and standard. The app-layer channel is justified only for *trusted-to-route but not-to-read* intermediaries: TLS inspection, CDN/WAF, edge-only PQ on cloud LBs [S18][S19] **(assessment)**.
- **If app-layer E2E is required:** replace the PQC-1 wire format (JSON + base64 handshake, custom HKDF schedule, custom record layer) with **OHTTP (RFC 9458) + BHTTP over HPKE `MLKEM768-X25519`**. Use chunked OHTTP for large or streaming bodies [S29][S30][S27].
  - Distribute the gateway key config **signed with ML-DSA-65 (RFC 9964 JWS)** and pin the signer fingerprint. That keeps your "pinned PQ identity" property [S34].
  - Rotate key configs frequently to bound request-side forward-secrecy exposure **(assessment)**.
  - Base the gateway on `ohttp-gateway` (Rust, has rotation, allowlists, metrics) [S32], or write a thin Python ASGI gateway on pyca HPKE **(assessment)**.
- **If per-session forward secrecy against gateway-key compromise is non-negotiable,** keeping a handshake is defensible. Even then:
  - Derive keys with standard HPKE/X-Wing instead of a custom HKDF over concatenated secrets.
  - Write it as a profile of an existing pattern rather than a new protocol.
  - Commission an external review before production. The README already notes the protocol is unreviewed.
- **Multi-language clients.** Rather than asking teams to re-implement PQC-1 in Java/.NET/Node/Go, rely on HPKE.
  - Go [S8], Swift [S58] and Python [S42] interoperate today.
  - Node has the X-Wing KEM primitive [S51].
  - Java/.NET would need HPKE + ML-KEM composition: n/v that JDK or .NET ship HPKE, and Bouncy Castle HPKE support is n/v.
- **Regulatory fit.** The BoI letter and INSS emphasise inventory, a plan and demonstrable service-level readiness [S69][S73]. An internal package with config-switchable modes and KATs supports "rollback with controls" and testing evidence. Pair it with an inventory/CBOM tool (IBM Explorer, QuProtect Recon, SandboxAQ, Q.security, QIZ) rather than building inventory yourself [S59][S61][S62][S66][S67] **(assessment)**.

---

## 5. What is genuinely unique here (assessment)

- **Not unique:** hybrid KEM, ML-DSA signatures, envelope encryption, AES-GCM records, gateway in front of backends, the KAT vectors themselves. All exist in standards and mature libraries (sections 1–3).
- **Plausibly unique or valuable:**
  1. A **Python facade with config/env-switchable `off|hybrid|pq` modes**, named exceptions, size tables, benchmarks and NIST KAT CI. No library surveyed offers this combination: pyca has the primitives but no policy layer, Tink's PQ is incomplete, liboqs has no hybrid and no production status [S42][S50][S44].
  2. A **PQ-enabled OHTTP-style enterprise gateway** with a **signed/pinned ML-DSA identity**, aimed at the *enterprise TLS-termination* threat model rather than privacy. Existing OHTTP gateways target IP-unlinkability and do not advertise PQ HPKE [S31][S32][S33]. Commercial PQ gateways are TLS proxies, not E2E-through-terminators [S59][S61].
  3. Local packaging: Hebrew documentation and alignment with Israeli regulator expectations (BoI inventory and plan, INSS service-level proof) [S69][S73].
- **Unique only in the risky sense:** the PQC-1 wire protocol and the custom KEM combiner and envelope format. These are where uniqueness creates cost (review, interop, maintenance) and little benefit.

---

## Sources

- [S1] OpenSSL 3.5 release notes: https://openssl-library.org/news/openssl-3.5-notes
- [S2] PostQuantum.com, OpenSSL 3.5 LTS until 8 Apr 2030: https://postquantum.com/security-pqc/openssl-3-5-pqc-default/
- [S3] NIST CMVP cert #5586, OpenSSL FIPS Provider: https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586
- [S4] RFC 10024, PQ/T Hybrid Key Agreement for TLS 1.3: https://rfc-editor.org/info/rfc10024/
- [S5] Google Security Blog, "A new path for Kyber on the web": https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html
- [S6] Go `crypto/tls/defaults.go`: https://tip.golang.org/src/crypto/tls/defaults.go
- [S7] Go 1.26 release notes: https://go.googlesource.com/website/+show/a5b778062e0b102d79aebb56be1aa72bc67b8d77/_content/doc/go1.26.md
- [S8] Go `crypto/hpke/pq.go`: https://go.dev/src/crypto/hpke/pq.go?m=text
- [S9] Geomys, Go and FIPS 140 November update: https://buttondown.com/geomys-fips140/archive/go-and-fips-140-november-update-2027/
- [S10] Go `crypto/mlkem` docs: https://pkg.go.dev/crypto/mlkem
- [S11] Oracle Java blog, PQC in LTS JDK releases: https://blogs.oracle.com/java/post-quantum-cryptography-in-long-term-support-jdk-releases
- [S12] JEP 527, PQ Hybrid Key Exchange for TLS 1.3: https://openjdk.org/jeps/527
- [S13] .NET Blog, Post-Quantum Cryptography in .NET: https://devblogs.microsoft.com/dotnet/post-quantum-cryptography-in-dotnet/
- [S14] NGINX blog, PQC support in NGINX: https://blog.nginx.org/blog/pqc-nginx
- [S15] HAProxy, PQC and TLS termination: https://cdn.haproxy.com/blog/how-to-enable-post-quantum-cryptography-and-tls-termination-with-haproxy
- [S16] HashiCorp Consul, Configure post-quantum TLS (Envoy): https://developer.hashicorp.com/consul/docs/secure/encryption/post-quantum
- [S17] AWS, ALB/NLB support post-quantum key exchange: https://aws.amazon.com/about-aws/whats-new/2025/11/network-load-balancers-post-quantum-key-exchange-tls
- [S18] Google Cloud, Post-quantum TLS for load balancing: https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls
- [S19] Azure Front Door TLS key exchange policy GA (AZ577668): https://mc.merill.net/message/AZ577668
- [S20] Cloudflare, Automatic Key Exchange for origins: https://blog.cloudflare.com/automatic-key-exchange-for-origins/
- [S21] Cloudflare, Post-quantum SASE: https://blog.cloudflare.com/post-quantum-sase
- [S22] AWS KMS adds ML-DSA: https://aws.amazon.com/about-aws/whats-new/2025/06/aws-kms-post-quantum-ml-dsa-digital-signatures
- [S23] Google Cloud, quantum-safe KEMs in Cloud KMS: https://cloud.google.com/blog/products/identity-security/announcing-quantum-safe-key-encapsulation-mechanisms-in-cloud-kms
- [S24] OpenSSH, Post-Quantum Cryptography: https://www.openssh.org/pq.html
- [S25] draft-ietf-ipsecme-ikev2-mlkem: https://datatracker.ietf.org/doc/html/draft-ietf-ipsecme-ikev2-mlkem
- [S26] NetBird quantum resistance (Rosenpass): https://www.mintlify.com/netbirdio/netbird/security/quantum-resistance
- [S27] draft-ietf-hpke-pq: https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/
- [S28] draft-connolly-cfrg-xwing-kem: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
- [S29] RFC 9458, Oblivious HTTP: https://www.rfc-editor.org/rfc/rfc9458.html
- [S30] draft-ietf-ohai-chunked-ohttp: https://datatracker.ietf.org/doc/html/draft-ietf-ohai-chunked-ohttp
- [S31] Cloudflare, Announcing Cloudflare OHTTP Gateway: https://blog.cloudflare.com/announcing-cloudflare-ohttp-gateway/
- [S32] `ohttp-gateway` crate README: https://docs.rs/crate/ohttp-gateway/latest/source/README.md
- [S33] Swift.org, Introducing Oblivious HTTP support in Swift: https://www.swift.org/blog/introducing-swift-nio-oblivious-http
- [S34] RFC 9964 (draft-ietf-cose-dilithium), ML-DSA for JOSE and COSE: https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/
- [S35] draft-ietf-jose-hpke-encrypt: https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-encrypt/
- [S36] draft-ietf-jose-hpke-pq-pqt: https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/
- [S37] draft-ietf-jose-pqc-kem (replaced by draft-ietf-cose-pqc-kem): https://datatracker.ietf.org/doc/draft-ietf-jose-pqc-kem/
- [S38] draft-ietf-mls-pq-ciphersuites-06: https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-06.html
- [S39] Signal, Signal Protocol and Post-Quantum Ratchets (SPQR): https://signal.org/blog/spqr/
- [S40] Apple Security Research, iMessage with PQ3: https://security.apple.com/blog/imessage-pq3/
- [S41] pyca/cryptography changelog: https://cryptography.io/changelog.html
- [S42] pyca/cryptography 49.0.0 HPKE docs: https://cryptography.io/en/49.0.0/hazmat/primitives/hpke/
- [S43] Trail of Bits, Shipping post-quantum cryptography to Python: https://blog.trailofbits.com/2026/06/30/shipping-post-quantum-cryptography-to-python/
- [S44] liboqs GitHub README: https://github.com/open-quantum-safe/liboqs
- [S45] Open Quantum Safe, liboqs page: https://openquantumsafe.org/liboqs/
- [S46] liboqs-python on PyPI: https://pypi.org/project/liboqs-python/
- [S47] AWS Security Blog, AWS-LC FIPS 3.0 with ML-KEM: https://aws.amazon.com/blogs/security/aws-lc-fips-3-0-first-cryptographic-library-to-include-ml-kem-in-fips-140-3-validation
- [S48] NIST CMVP cert #5298, AWS-LC 3: https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5298
- [S49] Bouncy Castle Java 1.82 / LTS 2.73.9 release: https://www.bouncycastle.org/resources/new-releases-bouncy-castle-java-1-82-and-bouncy-castle-java-lts-2-73-9/
- [S50] Tink roadmap: https://developers.google.com/tink/roadmap
- [S51] Node.js Web Crypto API docs: https://nodejs.org/api/webcrypto.md
- [S52] libsodium, Key encapsulation: https://doc.libsodium.org/doc/public-key_cryptography/key_encapsulation
- [S53] Botan release notes: https://botan.randombit.net/news.html
- [S54] wolfSSL, wolfCrypt FIPS 140-3 with PQC: https://www.wolfssl.com/?p=47093
- [S55] NIST pqc-forum, "Retiring PQClean": https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/Z30-l8mTNRU
- [S56] kyber-py on PyPI: https://pypi.org/project/kyber-py/
- [S57] xwing-kem on PyPI: https://pypi.org/project/xwing-kem/
- [S58] Apple CryptoKit, XWingMLKEM768X25519 HPKE serialization: https://developer.apple.com/documentation/cryptokit/xwingmlkem768x25519/publickey/hpkepublickeyserialization-implementations
- [S59] QuSecure, QuProtect R3 Platform Overview (PDF): https://www.qusecure.com/wp-content/uploads/2026/04/QuProtect-R3-Platform-Overview.pdf
- [S60] Help Net Security, QuProtect R3: https://www.helpnetsecurity.com/2025/09/18/qusecure-quprotect-r3-encryption/
- [S61] Quantum Computing Report, IBM unified Quantum Safe suite: https://quantumcomputingreport.com/ibm-launches-unified-quantum-safe-software-suite-to-automate-enterprise-pqc-migration/
- [S62] SandboxAQ AQtive Guard, Remediate: https://sandboxaq.com/solutions/security/remediate
- [S63] Quantum Xchange, Phio TX: https://quantumxc.com/phio/
- [S64] NIST CMVP cert #5587, PQShield PQCryptoLib-Core: https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5587
- [S65] PKI Consortium, PQC Capabilities Matrix: https://pkic.org/wg/pqc/pqccm/
- [S66] Ynet, Q.security raises $11.5M: https://www.ynetnews.com/business/article/rk2vncbkqx
- [S67] SecurityWeek, QIZ Security raises $17M: https://securityweek.com/qiz-security-raises-17-million-for-cryptographic-governance-platform
- [S68] Quantum Computing Report, Allot-led Israeli PQ communications consortium: https://quantumcomputingreport.com/allot-leads-founding-industry-and-academic-consortium-to-launch-israeli-post-quantum-communications-initiative/
- [S69] Bank of Israel, Supervisor of Banks letter, 7 Jan 2025 (EN): https://boi.org.il/media/sm4f1ssu/202501en.pdf
- [S70] GSMA, Post-Quantum Government Initiatives by Country (Israel/INCD 2022): https://www.gsma.com/newsroom/post-quantum-government-initiatives-by-country-and-region/
- [S71] Ynet, Israel ramps up encryption efforts (National Digital Agency): https://www.ynetnews.com/business/article/h1srzlgqkl
- [S72] Ministry of Communications, Intelligence Report: Quantum Computers and Information Security (July 2025): https://www.gov.il/BlobFolder/reports/08072025_3/en/Intelligence%20Report%20%E2%80%93%20Quantum%20Computers%20and%20Their%20Impact%20on%20Information%20Security.pdf
- [S73] INSS No. 2219, "Quantum Readiness" in National Infrastructure (29 Nov 2026): https://www.inss.org.il/wp-content/uploads/2026/11/No.-2219.pdf
