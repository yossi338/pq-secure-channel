# Edge box: post-quantum tunnel for legacy TCP devices

Status: **prototype, not externally reviewed.** Code: `src/pqchannel/edge.py`, CLI
`src/pqchannel/edge_cli.py`, tests `tests/test_edge.py`, demo `examples/edge_demo.py`.

## 1. Purpose

Many field devices (PLCs, meters, gateways) speak plain TCP (MQTT on 1883, Modbus/TCP on 502, ...)
and will never get new firmware. The edge box protects their traffic without touching the device:
a small box (Raspberry Pi, industrial router) next to the device runs `wrap`; a host next to the
backend runs `unwrap`. Everything between the two is protected with `pqchannel.session`
(hybrid X-Wing by default): one hello per TCP connection, then 34 bytes per frame.

```
legacy device --plain TCP--> [edge wrap] ===== untrusted network =====> [edge unwrap] --plain TCP--> upstream
   (no changes)              127.0.0.1:1883    PQ session per connection    0.0.0.0:7443          fixed host:port
```

The plaintext legs must stay on a trusted segment: ideally the device is cabled directly to the
box (or on its own VLAN), and unwrap runs on the same host or LAN as the upstream.

## 2. Usage

```bash
# backend side, once
pqchannel edge keygen --out edge_server.json          # edge_server.json (0600) + edge_server.pub.json
# device authentication (one key per wrap box; required by unwrap unless explicitly disabled)
pqchannel edge device-keygen --out plc7.json --device-id plc-7 --add-to devices.json

pqchannel edge unwrap --listen 0.0.0.0:7443 --key edge_server.json \
                      --upstream 127.0.0.1:1883 --devices devices.json [--replay-cache unwrap.ids]

# edge box next to the device (copy edge_server.pub.json and plc7.json to it)
pqchannel edge wrap --listen 127.0.0.1:1883 --server backend.example:7443 \
                    --server-pub edge_server.pub.json [--device-id plc-7 --device-key plc7.json]
```

Point the device at the box's listen address. Common options: `--max-connections` (default 256),
`--connect-timeout` (10 s; also the time unwrap waits for a hello), `--idle-timeout` (300 s, `0` = off).
Boxes without a reliable clock: `wrap --no-clock` and `unwrap --allow-no-clock` (see 4 and 5);
combine the latter with `--replay-cache FILE`.

`keygen`/`device-keygen` refuse to overwrite an existing key without `--force`; private files are
written with mode 0600 and refused at load time if group/other can read them. `devices.json` maps
`device_id` to the base64 public signing key (`{"plc-7": "..."}`); unwrap rejects unsigned hellos
and unknown or wrongly-signed devices. **`--devices` is required**: the server key is public (it is
copied to every box), so without device authentication anyone who has it could open tunnels to the
upstream. `--allow-unauthenticated-devices` runs without it (lab/demo use; a warning is printed).

Python API: `EdgeWrap(server_pub, (host, port), device_id, signing_key, timestamp, limits)` and
`EdgeUnwrap(private_key, (host, port), device_keys, allow_no_clock, limits,
allow_unauthenticated_devices=False, replay_cache=None)`; both have
`await start(host, port)`, `serve_forever()`, `close()` and a `stats` counter.

## 3. Wire format (wrap <-> unwrap, one TCP connection per device connection)

```
frame    = length(4, big-endian) | body          1 <= length <= 65 570 (64 KiB + 34)
frame 0  (wrap -> unwrap) : body = session hello (docs/PROTOCOL_SESSION.md), optionally signed
frame n  (both ways)      : body = session message; plaintext = type(1) | data
           type 0x00 = DATA (1..16 384 bytes of data), 0x01 = FIN (no data)
aad      = "pqchannel edge v1|" || device_id || "|up"     wrap -> unwrap
           "pqchannel edge v1|" || device_id || "|down"   unwrap -> wrap
```

Session messages already carry the direction type, session id and counter; the aad additionally
binds the stream label and device id. There is no reply to the hello: wrap starts sending data
immediately (0-RTT for the tunnel, no extra round trip on slow links).

Lifecycle: when the device (or upstream) half-closes its socket, the box sends an authenticated
FIN and calls `write_eof()` on the other side when the peer's FIN arrives. The tunnel connection is
closed cleanly only after FIN in both directions.

## 4. Security notes

* **Confidentiality and integrity** of the payload from wrap to unwrap, with server
  authentication by the pinned KEM public key (only the holder of `edge_server.json` can derive the
  keys). Optional device authentication with hybrid Ed25519 + ML-DSA-65 signed hellos.
* **Authenticated close.** TCP FIN/RST can be forged or injected by anyone on path. Without an
  in-band FIN, an attacker could cut the stream after any frame and the far side would see a normal
  end of data (e.g. a truncated config upload or Modbus write sequence). Here only an authenticated
  FIN record ends a direction; a TCP close without it is reported as `truncated stream` and both
  sides are aborted (RST to the plaintext peer), never as a clean close.
* **Replay / reordering.** Each frame is accepted once (session counters + sliding window). Because
  TCP is ordered, any duplicated, dropped-and-replayed or modified frame closes the connection.
* **Replay of whole recorded connections** (hello + frames). The hello gets no reply, so a replayed
  connection would otherwise push its old *up* data (e.g. a Modbus write) to the upstream again.
  Unwrap rejects it before connecting to the upstream, using three layers:
  1. a process-lifetime LRU of accepted session ids (`EdgeLimits.max_replay_ids`, default 10^6),
     also in no-clock mode (the session table forgets a session when its connection ends);
  2. with clocks: hellos older than `max_hello_age` (300 s) are rejected, and so are hellos
     timestamped before unwrap's own start time minus `restart_skew` (5 s; timestamps have 1 s
     resolution), so an unwrap restart does not reopen the replay window for older recordings;
  3. optional `--replay-cache FILE`: accepted ids are appended and fsynced before forwarding, and
     reloaded (last `max_replay_ids`) at start, which also covers restarts in no-clock mode.
* **Fail closed.** Any decrypt, replay, framing or protocol error aborts both sides. Logs contain
  only a connection number and a fixed reason label (`authentication failed`, `replay`, `bad frame`,
  ...), never key material, plaintext or attacker-supplied bytes.
* **No open relay.** Device authentication is on by default (see 2), and the upstream address is
  fixed in unwrap's configuration; nothing in the tunnel can select it.
* **DoS bounds.** Max frame size, max concurrent connections, connect/hello timeout and idle timeout.

## 5. Limitations (prototype)

* Not externally reviewed. Python/asyncio only; throughput is fine for MQTT/Modbus-class traffic,
  not tuned for bulk data.
* No forward secrecy against later theft of the unwrap KEM private key (same as `pqchannel.session`).
  Rotate it and keep it on a hardened host / HSM where possible; the hello is sent per connection,
  so rotation takes effect on reconnect.
* Traffic analysis: sizes (rounded only by 16 KiB chunking), timing and connection patterns are
  visible. No padding.
* Remaining replay windows: (a) with clocks and no `--replay-cache`, a connection recorded within
  `restart_skew` (5 s) before an unwrap restart can be replayed once after it; (b) `--allow-no-clock`
  without `--replay-cache`: every recorded connection can be replayed once after each unwrap
  restart, and LRU eviction (more than `max_replay_ids` connections) can also re-admit old ids;
  (c) the replay cache file must be on durable, private storage; deleting it reopens (b). The
  attacker still cannot read anything or forge new data. Use clocks (NTP/GPS) wherever possible,
  `--replay-cache` otherwise, and prefer idempotent upstream operations. With `--allow-no-clock`,
  unwrap also skips the age check for timestamped hellos.
* Session lifetime is managed by the tunnel (idle timeout on traffic in either direction, session
  dropped at connection end); the session table never expires or evicts the session of a live
  tunnel, so long-lived one-directional streams are not affected.
* The device key and the server public key sit on the edge box; physical compromise of the box
  allows impersonating that device (revoke it by removing it from `devices.json`). The plaintext leg
  between device and box is unprotected by design.
* One tunnel TCP connection per device connection (no multiplexing, no UDP). The wrap box does not
  retry: if unwrap is unreachable the device's connection is closed and the device's own reconnect
  logic applies.
