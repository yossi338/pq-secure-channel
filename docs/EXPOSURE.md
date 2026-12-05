# Exposure map (`pqchannel exposure`)

> Status: **prototype, not externally reviewed.** The report only reflects the inventory you write
> in the flows file plus optional point-in-time TLS probes. It is a planning and communication aid,
> not an audit or a compliance attestation.

## Purpose

For each data flow (device or app → intermediaries → service), show where the data is exposed:

* where TLS is **terminated by an intermediary** (CDN, WAF, load balancer, MQTT broker, API gateway),
  which therefore sees the plaintext;
* which TLS links lack **hybrid post-quantum key exchange** (`X25519MLKEM768`) and so are exposed to
  harvest-now-decrypt-later (HNDL);
* which flows are already **protected end to end** by pqchannel (`pqc2`, `session` or `envelope`),
  so intermediaries only see ciphertext.

Each flow gets a status, a severity, findings and concrete recommendations. Output is text, JSON or a
single self-contained HTML page for sales/compliance conversations.

## Usage

```bash
pqchannel exposure init flows.toml            # write the 4-flow template (refuses to overwrite without --force)
pqchannel exposure scan flows.toml            # text report on stdout
pqchannel exposure scan flows.toml --format html --out exposure.html
pqchannel exposure scan flows.json --format json --out exposure.json
pqchannel exposure scan flows.toml --probe --openssl /opt/openssl-3.5/bin/openssl --timeout 10
```

Exit codes of `scan`: **0** no flow is `EXPOSED_AT_INTERMEDIARY` or `HNDL_RISK`; **2** at least one is
(use it to fail a CI job); **1** input error (unreadable file, invalid TOML/JSON, validation error).

`--probe` checks every hop declared with `pq_tls = "probe"` once per endpoint, using the same handshake
as `pqchannel tls-check` (only `X25519MLKEM768` offered, TLS 1.3). It needs network access to the
endpoints and OpenSSL **3.5+**; with an older or missing openssl the probe is reported as inconclusive
and the link counts as unknown. Without `--probe`, `"probe"` hops count as unknown.

From Python:

```python
from pqchannel import exposure
report = exposure.scan(exposure.load("flows.toml"), probe=True, prober=my_prober)  # prober(endpoint) -> .ok/.detail
print(exposure.render(report, "text")); report.exit_code
```

`pqchannel.tlscheck.probe(target, openssl="openssl", timeout=15.0)` returns
`ProbeResult(ok, detail)` with `ok` = True / False / None (could not determine) and prints nothing.

## Flows file format

TOML (`[[flows]]` / `[[flows.hops]]`) or JSON (`{"flows": [...]}`); see
[`examples/flows.example.toml`](../examples/flows.example.toml) (identical to the `init` template).
Unknown keys are rejected.

| Key | Where | Required | Values |
|---|---|---|---|
| `version` | top | no | `1` |
| `title` | top | no | string shown in the report |
| `name` | flow | yes | string, unique |
| `data_class` | flow | no | string; `health`, `medical`, `phi`, `financial`, `payment`, `pci`, `banking`, `pii`, `personal`, `biometric`, `genetic`, `government`, `classified`, `secret`, `legal`, `credentials`, `children`, `location` count as sensitive |
| `retention_years` | flow | no | number 0-1000 |
| `e2e` | flow | yes | `none`, `pqc2`, `session`, `envelope` |
| `hops` | flow | yes | ordered list, origin first, destination last, at least 2 |
| `name` | hop | yes | string, unique within the flow |
| `kind` | hop | yes | `client`, `cdn`, `waf`, `lb`, `broker`, `gateway`, `backend`, `other` |
| `endpoint` | hop | no (yes for `"probe"`) | `host:port`, `[v6]:port`; port 1-65535 |
| `terminates_tls` | hop | yes | bool; must be `false` on the first hop and `true` on the last |
| `pq_tls` | hop | yes | `true`, `false`, `"probe"`, `"unknown"` |

### Model

* The **first hop** is the origin. Its `pq_tls` means "the origin *offers* `X25519MLKEM768`".
* For every other hop, `pq_tls` describes the TLS link **into** that hop (the hop's listener).
* A TLS **link** runs between consecutive TLS endpoints: from the origin (or the previous
  TLS-terminating hop) to the next hop with `terminates_tls = true`. Hops with `terminates_tls = false`
  are pass-through (L4) boxes carried inside the link; their `pq_tls` is ignored.
* The first link is PQ only if the origin offers *and* the terminating hop negotiates the hybrid group
  (any `false` → classical; otherwise any unknown → unknown). Later links are judged by the terminating
  hop only, assuming the re-originating intermediary offers the hybrid group.
* An **intermediary** is a TLS-terminating hop that is neither first nor last.
* **Plaintext visible** at: the origin, the destination, and (when `e2e = "none"`) every intermediary.

### Classification (first matching rule)

| Status | Rule | Base severity |
|---|---|---|
| `PROTECTED` | `e2e` is not `none`. Non-PQ links are reported as `METADATA_ONLY`. | info |
| `EXPOSED_AT_INTERMEDIARY` | an intermediary terminates TLS | high |
| `HNDL_RISK` | some link is classical (`pq` false) | medium |
| `UNKNOWN` | some link's PQ status is unknown | low |
| `TRANSPORT_OK` | all links PQ, only the destination terminates TLS | info |

For `EXPOSED_AT_INTERMEDIARY`, `HNDL_RISK` and `UNKNOWN`, severity rises one level for a sensitive
`data_class` and one level for `retention_years >= 10` (capped at `critical`). All findings are listed
regardless of which rule decided the status.

Finding codes: `TLS_TERMINATED_AT_INTERMEDIARY`, `TLS_TERMINATED_CIPHERTEXT_ONLY`, `NON_PQ_LINK`,
`METADATA_ONLY`, `UNKNOWN_PQ_LINK`, `NOT_PROBED`, `PROBE_INCONCLUSIVE`.

Recommendations are generated per finding, e.g. "put the pqchannel gateway behind <hop> and enable
e2e=pqc2" (or `session` / `envelope` when a broker is on the path), "enable X25519MLKEM768 on <hop>",
"update the TLS stack of <origin>", or "verify <hop> with `--probe` / `tls-check`".

## JSON output (schema `version: 1`)

```json
{
  "version": 1, "tool": "pqchannel exposure", "pqchannel_version": "0.4.0",
  "generated_at": "2026-12-06T10:00:00+00:00", "title": "...", "probed": false,
  "summary": {"flows": 4, "counts": {"EXPOSED_AT_INTERMEDIARY": 2, "HNDL_RISK": 0, "UNKNOWN": 0,
              "TRANSPORT_OK": 1, "PROTECTED": 1}, "exit_code": 2},
  "flows": [{
    "name": "...", "data_class": "health", "retention_years": 25, "e2e": "none",
    "status": "EXPOSED_AT_INTERMEDIARY", "severity": "critical", "sensitive": true, "long_retention": true,
    "hops": [{"name": "...", "kind": "cdn", "endpoint": "host:443", "role": "intermediary",
              "terminates_tls": true, "pq_tls_declared": "probe", "pq_tls": null,
              "probe": {"ok": null, "detail": "..."}, "plaintext_visible": true}],
    "links": [{"from": "...", "to": "...", "via": [], "pq": false}],
    "findings": [{"code": "NON_PQ_LINK", "hop": "...", "message": "..."}],
    "recommendations": ["..."]
  }],
  "disclaimer": "..."
}
```

`role` is `origin`, `intermediary`, `pass-through` or `destination`; `pq_tls` / `pq` are
`true`, `false` or `null` (unknown). New fields may be added within version 1; existing ones keep their meaning.

## HTML output

One file, inline CSS, no scripts and no external assets. All strings from the flows file and from
probes are escaped with `html.escape`. It shows summary counts, one row per flow with a coloured status,
the hop chain (red = plaintext visible, link labels PQ / classical / unknown), findings,
recommendations, the generation timestamp and the disclaimer.

## Security notes

* The flows file is trusted configuration; it should contain no secrets. Error messages name the flow/hop
  and quote offending values truncated to 60 characters.
* `--probe` runs `openssl s_client` against the listed endpoints (argument list, no shell). Endpoints
  must match `host:port` and cannot start with `-`. Only probe systems you are authorised to test.
* Probe results are point-in-time and observed from where you run the tool; a different network path
  (other PoP, other middlebox) may behave differently.

## Limitations

* Prototype, not externally reviewed.
* The model is only as good as the inventory: undeclared hops (TLS inspection proxies, service mesh
  sidecars, logging taps) are invisible to it.
* Cleartext (non-TLS) links are not modelled separately; declare them as `pq_tls = false`.
* The origin's capability cannot be probed; set it from the client's TLS stack version.
* Re-originated links assume the intermediary offers the hybrid group; probing measures the listener only.
* `e2e` is taken at face value: the tool does not verify that pqchannel is actually deployed, nor where
  the pqchannel gateway sits relative to the destination.
* Severity rules (sensitive classes, 10-year threshold) are heuristic and fixed in this version.
