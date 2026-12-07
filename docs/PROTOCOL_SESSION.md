# pqchannel session v1: compact post-quantum sessions for IoT and messaging

Status: added in 0.4.0 (wire format final in 0.5.0), **not yet externally reviewed** (see
[reviews/EXTERNAL_REVIEW_SCOPE.md](reviews/EXTERNAL_REVIEW_SCOPE.md)). Code: `src/pqchannel/session.py`.
Tests: `tests/test_session.py`, known-answer vectors `tests/kat/pqchannel_session_v1.json`
(checked by `tests/test_session_kat.py`), fuzzing `tests/test_fuzz.py`. Demo: `python -m demo.iot.mqtt_demo`.

## 1. Goal

End-to-end, post-quantum protection between a device and its backend when messages pass through
brokers, gateways or clouds that terminate TLS (MQTT brokers, IoT hubs, LoRaWAN network servers,
message queues). One key exchange per session, then a small fixed overhead per message, so it fits
constrained links.

| | Size (X-Wing, hybrid default) |
|---|---|
| Hello (once per session), with or without PSK device authentication | 25 + len(device_id) + 1120 + 16 bytes ≈ 1.2 KB |
| + device signature (optional, instead of or in addition to PSK) | ≈ 3.4 KB (Ed25519 + ML-DSA-65); ≈ 70 B in `off` mode |
| Each message | payload + **34 bytes** |

Compare with `envelope.seal`, which costs ≈ 1.15 KB per message because each one carries a full KEM
ciphertext.

## 2. Keys and trust

* **Server KEM key pair** (`kem.generate_keypair()`): private key on the server (HSM / KMS where
  possible); the public key is provisioned into every device and pinned. Only the server can derive
  session keys, which authenticates the server.
* **Device authentication** (optional), either or both:
  * **PSK** (recommended for constrained links): 32 random bytes per device, burned in at the factory
    (secure element where possible); the server keeps `device_id -> PSK` (database / KMS). It enters
    the HPKE key schedule (RFC 9180 `mode_psk`, `psk_id = device_id`), so only a device that holds it
    can produce a valid hello tag. No extra bytes. The server must protect the PSK table: whoever
    reads it can impersonate those devices (not read their traffic).
  * **Signature**: device signing key pair (`sign.generate_keypair()`); the server keeps only public
    keys, so a leaked server table does not allow impersonation. Costs ≈ 3.4 KB per hello.
  When the server is configured with PSKs or keys, hellos without valid device authentication and
  unknown devices are rejected.

## 3. Wire format (all integers big-endian)

```
hello   = 0x01 | 0x01 | nonce(8) | kem_scheme(1) | auth(1) | key_id(4) | t(8) | id_len(1) | device_id | enc | tag(16) | [signature]
          auth: 0x00 = none, 0x01 = PSK (device_id must be non-empty)
          key_id = SHA-256(server public key, with its 5-byte header)[:4]
message = 0x01 | type(1) | session_id(8) | counter(8) | ciphertext || tag(16)
          type: 0x02 = device -> server (up), 0x03 = server -> device (down)
```

`t` is Unix time in seconds, or 0 when the device has no clock. `nonce` is 8 random bytes chosen by
the device. `key_id` names the server key the hello was sealed to, so a server can hold the current
and the next key during rotation. The `session_id` in message headers is **derived** from the key
exchange (section 4), so no other party can choose or squat it. `kem_scheme` is the scheme id from the key header (X-Wing, ML-KEM-768/1024,
MLKEM1024-P384 or X25519).

## 4. Key schedule

```
prefix        = hello[: up to and including device_id]
enc, ctx      = HPKE.SetupBaseS(server_pk, info = "pqchannel session v1\0" || prefix)          (auth = none)
              = HPKE.SetupPSKS(server_pk, info, psk = device PSK, psk_id = device_id)      (auth = psk)
                  suite = (KEM of the key, HKDF-SHA256, AES-256-GCM)
k_up          = ctx.Export("pqchannel session up",   32)
k_down        = ctx.Export("pqchannel session down", 32)
session_id    = ctx.Export("pqchannel session id", 8)
tag           = AES-256-GCM(k_up, nonce = 0x00^4 || 0^8, aad = prefix || enc, plaintext = "")
signature     = sign(device_sk, hello[: up to and including tag], context = "pqchannel session hello v1")
```

Message encryption: `AES-256-GCM(k_dir, nonce = 0x00000000 || counter(8), aad = header(18) || app_aad)`.
The application `aad` should bind the routing context, for example the MQTT topic.

## 4a. Forward-secret handshake (hello type 0x04, optional)

The hello of section 3 is one-way: whoever later steals the server's KEM private key (and, with
`auth = psk`, the device's PSK) can decrypt every recorded session. The forward-secret handshake adds
an ephemeral KEM key pair on the device and one answer from the server, so recorded sessions stay
confidential even if both long-term secrets leak later. It costs one round trip and about
1.2 KB more in each direction (X-Wing). Devices and servers that do not use it are unaffected; a
server accepts both kinds of hello unless configured with `require_forward_secrecy=True`.

```
hello_fs = 0x01 | 0x04 | nonce(8) | kem_scheme(1) | auth(1) | key_id(4) | t(8) | id_len(1) | device_id | eph_pk | enc | tag(16) | [signature]
ack      = 0x01 | 0x05 | hello_id(8) | enc2 | tag2(16)
```

`eph_pk` is a fresh public key of the same KEM as the server key (`kem_scheme`), raw (no pqchannel
header; X-Wing: 1216 bytes). The device keeps its private key only until the ack arrives.

```
prefix        = hello_fs[: up to and including eph_pk]
enc, ctx1     = as in section 4, with this prefix (base mode or psk mode)
k1            = ctx1.Export("pqchannel session up", 32)
hello_id      = ctx1.Export("pqchannel session id", 8)
tag           = AES-256-GCM(k1, nonce = 0, aad = prefix || enc, "")
signature     = as in section 4 (over hello_fs[: up to and including tag])
fs_psk        = ctx1.Export("pqchannel session fs psk", 32)

enc2, ctx2    = HPKE.SetupPSKS(eph_pk, info = "pqchannel session fs v1\0" || hello_fs[: up to and including tag],
                               psk = fs_psk, psk_id = "pqchannel session fs")          (server)
k_up          = ctx2.Export("pqchannel session up",   32)
k_down        = ctx2.Export("pqchannel session down", 32)
session_id    = ctx2.Export("pqchannel session id", 8)
tag2          = AES-256-GCM(k_down, nonce = 0, aad = ack[: up to and including enc2], "")
```

The server verifies the hello (tag, device authentication, freshness) exactly as for type 0x01
**before** it encapsulates to `eph_pk`, then sends the ack on the device's down channel. The device
accepts one ack: `hello_id` must match its pending hello and `tag2` must verify; then it deletes the
ephemeral private key and `fs_psk`. Messages then use section 3's format with the keys and
`session_id` from `ctx2`. The up counter starts at 1 (0 is unused) and the down counter at 1 (0 was
`tag2`), as in the one-way session.

Properties:
* **Forward secrecy:** session keys depend on the ephemeral KEM, whose private key never leaves the
  device and is deleted after the ack. A later leak of the server key and of the PSK gives `fs_psk`
  but not the KEM shared secret of `enc2`.
* **Server authentication is explicit:** only the holder of the server key can compute `fs_psk`, so
  a valid `tag2` proves the server's key; the one-way session only proves it implicitly when the first
  down message arrives.
* **Device authentication** is unchanged (PSK in `ctx1` and/or the signature, both over a hello that
  contains `eph_pk`, so an attacker cannot swap the ephemeral key).
* **Replay:** a replayed `hello_fs` gives the attacker nothing (it cannot decapsulate `enc2`), and old
  recorded messages do not match the new keys. The server still remembers `hello_id`s (LRU bounded by
  `max_recent_hellos`, also without timestamps) so replays cannot fill a device's session quota.
* **Cost:** the device additionally generates a key pair and decapsulates once (for X-Wing about the
  cost of the encapsulation it already does). Server: one more encapsulation per hello.
* `MLKEM1024-P384` server keys and classical-only keys behave as in section 4; a smaller ephemeral KEM
  (ML-KEM-512 for LoRaWAN-size links) is future work.

Design references: KEMTLS with pre-distributed keys (Schwabe, Stebila, Wiggers, "More efficient
post-quantum KEMTLS with pre-distributed public keys", ESORICS 2021), PQNoise (Angel et al., CCS 2022),
and the IETF drafts on authenticated KEM / PSK handshakes for constrained devices (EDHOC-PSK).

## 5. Counters, replay and freshness

* Each direction has its own key and its own counter. The device starts `up` at 1 (0 is the hello
  tag); the server starts `down` at 0. A counter is never reused under a key; at 2^48 the session
  must be renewed.
* Counters live in memory. After a reboot the device sends a new hello.
* The receiver keeps a 64-message sliding window: each counter is accepted once; reordering within
  the window is accepted; older messages are rejected. MQTT QoS 1 redelivery therefore surfaces as
  `ReplayError`, which the application can ignore.
* The server rejects hellos whose `t` is more than `max_hello_age` (default 300 s) from its clock,
  and remembers accepted session ids for 2 × `max_hello_age`, so a hello is accepted once.
* With `max_hello_age=None` (devices without a clock) a hello is rejected only while its session is
  held. After a server restart or eviction, a replayed hello and its old messages could be accepted
  again. Use timestamps where possible, or persist accepted session ids.

## 6. Server state

`SessionServer` keeps up to `max_sessions` sessions (LRU) and drops sessions idle for `idle_timeout`.
Each device holds at most `max_sessions_per_device` sessions (default 8; its own oldest is dropped
first), so one device cannot evict the others. Authenticated and unauthenticated hellos are counted
in separate buckets. An unauthenticated device id is only a claim, so all unauthenticated sessions are
also capped together (`max_unauthenticated_sessions`, default `max_sessions`) and, when the server is
full, an unauthenticated hello only displaces another unauthenticated session: it never evicts an
authenticated one, and is refused with `SessionLimitError` if no unauthenticated session is left. Accepted session ids are remembered (bounded by `max_recent_hellos`) for
2 x `max_hello_age`, so a hello is accepted once.

Every authentication failure of a hello (bad tag, unknown device, wrong PSK, bad or missing
signature, device authentication required) raises the same `DecryptionError("hello rejected")`, and
an unknown device costs the server the same work as a known one (a dummy PSK or verification key),
so error type and timing do not reveal which device ids exist. Classical-only (X25519) server keys
are refused unless `allow_classical=True` (tests only).
A message for an unknown session raises `UnknownSessionError`; the device should send a new hello
(e.g. the server publishes a "rehello" request on the device's down topic).

## 7. Test vectors for other implementations

`tests/kat/pqchannel_session_v1.json` holds six vectors (X-Wing with no auth, PSK, signature and
PSK without clock; ML-KEM only; X25519 only). For each one an implementation must derive `k_up` and
`k_down` from the hello and `server_sk`, verify the tag (and signature), decrypt every message, and
re-encrypt every payload with the given counter and aad to the exact same bytes.
`tests/test_session_kat.py::test_spec_rederivation` does this using only HPKE and AES-GCM, as a
reference for ports (C, Java, Rust).

## 8. Limits

* The one-way hello (type 0x01) has no forward secrecy against later theft of the server's KEM
  private key: use the forward-secret handshake (section 4a) where a round trip is acceptable, and
  rotate the server key either way (devices can hold the current and the next public key).
* Only the payload is protected: topics, sizes and timing remain visible to the broker. Pad payloads
  if their size is sensitive.
* Server side in Python. Device side in Python and in C (`c/`, one-way hello only so far; the
  forward-secret handshake is Python only).
