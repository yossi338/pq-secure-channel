# Security policy

pq-secure-channel is cryptographic software. Please report vulnerabilities **privately**, never in a
public issue, pull request or discussion.

## How to report

Use GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on
[github.com/yossi338/pq-secure-channel](https://github.com/yossi338/pq-secure-channel/security/advisories/new).

Please include:

- the affected version or commit, and the component (`kem`, `sign`, `envelope`, `hpke`, `ohttp`,
  gateway, Python client, Java client, CLI);
- what an attacker can do (read, forge, replay, downgrade, crash, bypass client authentication, ...)
  and from which position (network, TLS terminator, malicious client, compromised gateway key);
- a proof of concept or failing test if you have one.

You can write in English or Hebrew.

## What to expect

| Step | Target |
|---|---|
| Acknowledgement | within 3 working days |
| First assessment (valid / not valid, severity) | within 10 working days |
| Fix or mitigation for high / critical issues | as fast as possible, normally within 30 days |
| Public advisory | after a fix is available, coordinated with the reporter |

Reporters are credited in the advisory and in `CHANGELOG.md` unless they prefer otherwise.

## Supported versions

| Version | Supported |
|---|---|
| 0.3.x | ✅ security fixes |
| < 0.3 (PQC-1 only, self-designed combiner) | ❌ upgrade to 0.3.x |

## Scope and current status

The project has **not yet had an external cryptographic review** and is not recommended for
production. The review scope is in
[docs/reviews/EXTERNAL_REVIEW_SCOPE.md](docs/reviews/EXTERNAL_REVIEW_SCOPE.md).

In scope: everything in `src/pqchannel/`, `clients/java/` and the wire formats in `docs/`.

Out of scope: bugs in OpenSSL, `cryptography` (pyca) or the JDK (report those upstream, but tell us
if pqchannel uses them unsafely); the demo backend and MITM proxy in `demo/` (they are intentionally
insecure test fixtures); denial of service that needs more traffic than the configured rate limits.
