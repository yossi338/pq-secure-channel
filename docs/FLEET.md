# Fleet-wide algorithm switch and crypto-agility drill (`pqchannel.fleet`)

Status: **prototype, not externally reviewed.** Module `pqchannel.fleet`, CLI `pqchannel fleet`.

## Purpose

Regulators increasingly ask for *crypto-agility*: the ability to change algorithms across all
systems quickly, and evidence that it works. This feature gives a control plane one signed object
that switches a whole fleet (e.g. "fleet `meters-eu`: mode `pq`, ML-KEM-1024, ML-DSA-87, from time
T"), makes every device prove that the new settings work before it commits them, and produces a
signed drill report that can be handed to an auditor.

## Flow

1. **Policy.** The control plane signs a policy with its `Signer` (local file, env/secret, or
   HSM/KMS command). Devices pinned the signer's public key at provisioning.
2. **Apply (device).** `DeviceAgent.apply(blob)`:
   1. verifies the signature against the pinned key (before trusting any field),
   2. checks fleet, validity window (`not_before` / `expires_at`, 60 s leeway),
      `serial > max(applied serial, provisioned min_serial)`, and, while the device has never
      applied a policy, that the policy was issued at most 24 h ago (`too_old`; configurable),
   3. self-tests the NEW settings with throw-away keys: KEM key generation (scheme must match the
      requested mode/param), encapsulate/decapsulate, envelope seal/open (plus tamper rejection),
      signature sign/verify (plus wrong-message rejection), and a full `pqchannel.session`
      round trip (signed hello, accept, seal/open in both directions),
   4. only if every check passes, writes the new state atomically (temp file in the same
      directory, fsync, `os.replace`, mode 0600). On any failure the old state is untouched,
   5. returns a `DeviceReport`, signed with the device key if one is configured.
3. **Report (control plane).** `aggregate()` verifies the policy, authenticates each report against
   the device's registered public key, binds it to the policy (SHA-256 digest, serial, fleet),
   counts and signs the drill report. `verify_drill()` checks it; `render_html()` gives a
   self-contained HTML page (all values HTML-escaped, no external resources).

Applications read the device's effective settings with `DeviceAgent.settings()` (a
`config.Settings`) and pass them as explicit `mode=` / `param=` arguments.

## Formats

All signed objects are JSON:

```json
{"policy": {...}, "signature": "<base64 pqchannel.sign signature>", "signer": "<signer fingerprint>"}
```

The signature covers the **canonical encoding** of the inner object: `json.dumps(obj,
sort_keys=True, separators=(",", ":"), ensure_ascii=False)` as UTF-8. Duplicate JSON keys are
rejected. Context strings (domain separation, so one kind can never be replayed as another):

| object | key | context |
|---|---|---|
| policy | `policy` | `pqchannel fleet policy v1` |
| device report | `report` | `pqchannel fleet report v1` |
| drill report | `drill` | `pqchannel fleet drill v1` |

**Policy** (all fields required, no others allowed):
`format="pqchannel-fleet-policy"`, `version=1`, `fleet` (1-128 printable chars), `serial`
(int >= 1, monotonic), `mode` (`off|hybrid|pq`), `kem` (`ML-KEM-768|ML-KEM-1024`), `sig`
(`ML-DSA-65|ML-DSA-87`), `issued_at`, `not_before`, `expires_at` (unix seconds), `drill` (bool).
Optional `signers`: 1 to 4 base64 control-plane public keys. Present only when set, so policies
without it are byte-for-byte unchanged. `serial` is at most 2^53 - 1.

**Device report:** `device_id`, `fleet`, `serial` (policy serial the report is about; as claimed
if the policy was rejected), `policy_digest` (SHA-256 hex of the canonical policy), `ok`,
`previous` and `new` `{mode, kem, sig}`, `checks` `[{name, ok, ms}]`, `total_ms`, `error`
(`bad_signature`, `malformed`, `wrong_fleet`, `not_yet_valid`, `expired`, `replay`,
`too_old`, `serial_jump`, `selftest_failed:<check>`, `state_write_failed`), `warnings`, `drill`, `state_serial`,
`reported_at`, `device_key` (fingerprint). No key material, plaintexts or secrets.

**Device state** (`pqchannel-fleet-state`, 0600): `device_id`, `fleet`, `serial`, `mode`, `kem`,
`sig`, `applied_at`, `policy_digest`, and `signers` once a policy has set them. Before the first policy the device is at serial 0 with its
`config.resolve()` settings.

**Drill report:** `fleet`, `serial`, `drill`, the full `policy` and its digest, `target`,
`generated_at`, `reports_authenticated`, `totals` (`expected`, `reported`, `applied`, `failed`,
`missing`, `invalid_signature`, `wrong_serial`, `duplicate`, `malformed`, `unexpected`,
`downgrade_warnings`, `success_rate`), `durations_ms` (count/min/median/p95/max of apply time), and
per-device rows with a `status`. A device counts as reported only through a valid report; a forged
report for a device leaves it `missing`.

Every report is strictly validated before use (exact field set, types, known error codes, `ok`
consistent with `error`, settings from the allowed lists, `total_ms` finite and non-negative,
`warnings` a list of at most 16 printable strings of at most 200 characters); anything else is
counted as `malformed`, never raised. Only `applied` / `failed` rows carry the device's
self-reported content (`ok`, `error`, `previous`, `new`, `total_ms`, `warnings`, `authenticated`);
`malformed`, `invalid_signature`, `wrong_serial`, `duplicate` and `unexpected` rows contain only
`device_id` and `status`. `policy_warnings` is derived from the policy itself (e.g. mode `off`)
plus the warnings of applied/failed devices whose reports were signature-checked; without
`--device-pubs` no device text enters `policy_warnings`.

## CLI

```bash
pqchannel signer-keygen --out cp.json                    # control plane (reuse existing command)
pqchannel fleet policy --fleet meters --serial 7 --mode pq --kem ML-KEM-1024 --sig ML-DSA-87 \
    --drill --valid-days 7 --signer cp.json --out policy.json   [--previous old_policy.json]
pqchannel fleet apply --policy policy.json --pin cp.pub.json --device-id meter-0042 --fleet meters \
    --state /var/lib/pqc/fleet.json --device-key device.json --report-out r/meter-0042.json \
    [--min-serial 6] [--max-age-without-state 86400] [--max-serial-step 1000000]
pqchannel fleet report --policy policy.json --reports r/ --expect devices.txt \
    --device-pubs devices.json --signer cp.json --out drill.json --html drill.html
pqchannel fleet verify-drill --drill drill.json --pin cp.pub.json
pqchannel fleet switch --fleet demo --mode pq --drill --simulate 50 --failure-rate 0.05 \
    --signer cp.json --out-dir drill-demo/                    # one-shot demo
```

`devices.json` maps device id to the base64 public signing key (the `public_key` of a
`signer-keygen` `.pub.json`). Signer options everywhere: `--signer`, `--signer-env`,
`--signer-cmd` + `--signer-pub`. `apply` exits 2 when the policy is rejected or the self-test fails.

## Security notes

* **Rollback / replay.** Devices accept only `serial > applied serial`, persisted across restarts.
  A replayed or older policy (e.g. an attacker re-sending a signed "mode off" from last year) is
  rejected, even if still inside its validity window.
* **Residual risk: rollback protection is only as strong as the state file.** If the state file is
  lost, reset or deleted (factory reset, attacker with write access to the device filesystem), the
  device falls back to serial 0. Mitigations in this prototype:
  `min_serial` / `--min-serial`, a provisioned floor that is never undercut; and
  `max_policy_age_without_state` / `--max-age-without-state` (default 24 h), with which a state-less
  device rejects policies issued longer ago than that. Within that window, an older signed policy
  with a serial above the floor can still be applied once. Keep validity windows short.
  On real devices, store the serial in protected storage: a hardware monotonic counter
  (TPM NV counter, secure element, eMMC RPMB, TEE secure storage) or at least a partition the
  application user cannot write, and raise the provisioned floor with each firmware release.
* **Deliberate downgrades** are issued as a *new higher serial*, so they are explicit, signed and
  appear in the audit trail. Lowering security (pq -> hybrid -> off, ML-KEM-1024 -> 768,
  ML-DSA-87 -> 65) produces warnings in the device log, the device report and the drill report;
  `fleet policy --previous` also warns when issuing one. Mode `off` always warns.
* **Serial jumps.** A policy may not skip more than `max_serial_step` (default 1,000,000,
  `--max-serial-step`, 0 = no limit) past the applied serial (error `serial_jump`). Without this, a
  typo or a stolen key could apply a serial so high that no later policy is ever accepted.
* **Signature first.** Fleet, times and serial are only evaluated after the signature verifies.
  The policy signer is pinned by public key (fingerprint mismatch is rejected).
* **Signer rotation and revocation.** A device can be provisioned with more than one key
  (`--pin` repeatable: current and next). A policy with `signers` (`fleet policy --signers A.pub.json
  --signers B.pub.json`) replaces the device's trusted keys from then on: list the current and the next
  key to start a rotation, then issue a policy signed by the next key that lists only itself to revoke
  the old one. The rotation policy must be signed by a key the device trusts at that moment, so a stolen
  key can also rotate: revoke it before the attacker does, and keep keys in an HSM/KMS.
* **State file permissions.** On POSIX the agent refuses a state file that group or others can write
  (it holds the rollback serial and the trusted keys). It still has no integrity protection of its
  own against someone who can write it as the device user.
* **Fail safe.** A failing self-test (or failed state write) keeps the previous settings; the same
  serial can be retried later because it was never applied.
* **Report authenticity.** Without `--device-pubs` reports are counted but marked
  `reports_authenticated: false`. With it, unsigned, forged or tampered reports count as
  `invalid_signature` and the device stays `missing`.
* The control-plane key signs policies that can lower a fleet's security: keep it in an HSM/KMS
  (`--signer-cmd`) and protect the issuing process (four-eyes) accordingly.

## Limitations

* Prototype, not externally reviewed.
* No transport: policies and reports are files; distribution (MDM, MQTT, OTA) is up to the user.
* The self-test proves the local crypto stack works in the new mode with throw-away keys; it does
  not re-key the device's long-term identities or check that its peers support the new settings.
  Roll out server/peer support first.
* Canonical JSON is Python's `json` (no floats in policies; report timings are floats). Other
  implementations would need RFC 8785 (JCS) compatible encoding.
* Rollback protection depends on the state file (see Security notes); the cheap mitigations above
  narrow but do not close the window.
* A device's first `apply` without `--fleet` enrolls in the fleet named by the (signed) policy.
* No file locking: one agent process per state file. Wall-clock time is trusted for validity
  windows; a device with a badly wrong clock rejects or accepts accordingly.
* The `drill` flag is informational (reports and drill report carry it); reverting after a drill
  is a new policy with a higher serial.
* `simulate()` runs agents in-process for demos/tests; timings do not reflect real hardware.
