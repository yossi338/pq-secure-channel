"""Edge box (wrap / unwrap) tests: localhost only, random ports, plain asyncio."""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import stat

import pytest

from pqchannel import edge, kem, sign
from pqchannel.edge import EdgeLimits, EdgeUnwrap, EdgeWrap

MARKER = b"PLAINTEXT-MARKER-7f3a"
LIMITS = EdgeLimits(connect_timeout=5, idle_timeout=10)


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 30))


async def echo_upstream():
    async def h(r, w):
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
        w.close()

    srv = await asyncio.start_server(h, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


class Spy:
    """Frame-aware man in the middle between wrap and unwrap. ``hook(direction, index, frame)``
    returns a list of frames to forward (``[]`` drops, ``None`` cuts the connection)."""

    def __init__(self, target_port, hook=None):
        self.target_port, self.hook = target_port, hook
        self.seen = bytearray()

    async def start(self):
        self.srv = await asyncio.start_server(self._h, "127.0.0.1", 0)
        return self.srv.sockets[0].getsockname()[1]

    async def _h(self, r, w):
        tr, tw = await asyncio.open_connection("127.0.0.1", self.target_port)

        async def pipe(src, dst, direction):
            i = 0
            try:
                while (f := await edge.read_frame(src)) is not None:
                    self.seen += f
                    out = self.hook(direction, i, f) if self.hook else [f]
                    i += 1
                    if out is None:
                        dst.close()
                        w.close()
                        tw.close()
                        return
                    for x in out:
                        edge.write_frame(dst, x)
                    await dst.drain()
                dst.close()
            except (ConnectionError, edge.FrameError):
                dst.close()

        await asyncio.gather(pipe(r, tw, "up"), pipe(tr, w, "down"), return_exceptions=True)


async def setup(hook=None, device_keys=None, device_id=b"meter-1", signing_key=None):
    keys = kem.generate_keypair()
    up_srv, up_port = await echo_upstream()
    unwrap = EdgeUnwrap(keys.private_key, ("127.0.0.1", up_port), device_keys=device_keys, limits=LIMITS,
                        allow_unauthenticated_devices=device_keys is None)
    _, unwrap_port = await unwrap.start("127.0.0.1", 0)
    spy = Spy(unwrap_port, hook)
    spy_port = await spy.start()
    wrap = EdgeWrap(keys.public_key, ("127.0.0.1", spy_port), device_id=device_id, signing_key=signing_key,
                    limits=LIMITS)
    _, wrap_port = await wrap.start("127.0.0.1", 0)

    async def teardown():
        await wrap.close()
        await unwrap.close()
        spy.srv.close()
        up_srv.close()

    return wrap_port, wrap, unwrap, spy, teardown


async def device_roundtrip(port, payload):
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(payload)
    await w.drain()
    w.write_eof()
    got = await read_all(r)
    w.close()
    return got


async def read_all(r):
    """Read until EOF; a reset (abort by the edge box) counts as "nothing more"."""
    try:
        return await r.read(-1)
    except ConnectionError:
        return b""


async def wait_for_stat(server, key, timeout=5.0):
    for _ in range(int(timeout / 0.02)):
        if server.stats[key]:
            return
        await asyncio.sleep(0.02)
    raise AssertionError(f"{key!r} not in {dict(server.stats)}")


def test_roundtrip_bytes_exact_and_spy_sees_only_ciphertext():
    async def main():
        port, wrap, unwrap, spy, td = await setup()
        try:
            small = MARKER + b" hello"
            assert await device_roundtrip(port, small) == small
            big = (MARKER + os.urandom(1000)) * 200          # ~200 KB, both directions
            assert await device_roundtrip(port, big) == big
            await wait_for_stat(unwrap, "clean close")
            await wait_for_stat(wrap, "clean close")
            assert MARKER not in bytes(spy.seen)
            assert len(spy.seen) > 2 * len(big)
            assert not [k for k in unwrap.stats if k.startswith("error")]
        finally:
            await td()
    run(main())


def test_half_close_propagates():
    async def main():
        port, wrap, unwrap, spy, td = await setup()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"abc")
            await w.drain()
            assert await r.readexactly(3) == b"abc"     # stream still open both ways
            w.write_eof()
            assert await r.read(-1) == b""             # upstream closed -> FIN -> device EOF
            w.close()
            await wait_for_stat(unwrap, "clean close")
        finally:
            await td()
    run(main())


def test_tampered_frame_closes_connection():
    def hook(d, i, f):
        if d == "up" and i == 1:
            f = bytearray(f)
            f[-1] ^= 1
            return [bytes(f)]
        return [f]

    async def main():
        port, wrap, unwrap, spy, td = await setup(hook)
        try:
            got = await device_roundtrip(port, MARKER)
            assert got == b""
            await wait_for_stat(unwrap, "error: authentication failed")
            assert unwrap.stats["clean close"] == 0
        finally:
            await td()
    run(main())


def test_replayed_frame_rejected():
    def hook(d, i, f):
        return [f, f] if d == "up" and i == 1 else [f]

    async def main():
        port, wrap, unwrap, spy, td = await setup(hook)
        try:
            await device_roundtrip(port, MARKER)
            await wait_for_stat(unwrap, "error: replay")
            assert unwrap.stats["clean close"] == 0
        finally:
            await td()
    run(main())


def test_truncation_without_fin_detected():
    def hook(d, i, f):
        return None if d == "up" and i == 2 else [f]     # hello, data, then cut instead of FIN

    async def main():
        port, wrap, unwrap, spy, td = await setup(hook)
        try:
            await device_roundtrip(port, MARKER)
            await wait_for_stat(unwrap, "error: truncated stream")
            assert unwrap.stats["clean close"] == 0
        finally:
            await td()
    run(main())


def test_dropped_fin_frame_is_not_a_clean_close():
    def hook(d, i, f):
        return [] if d == "down" else [f]     # drop every frame toward the device

    async def main():
        port, wrap, unwrap, spy, td = await setup(hook)
        try:
            assert await device_roundtrip(port, MARKER) == b""
            await wait_for_stat(wrap, "error: truncated stream")
            assert wrap.stats["clean close"] == 0
        finally:
            await td()
    run(main())


def test_device_auth_known_unknown_and_unsigned():
    dev_ok, dev_bad = sign.generate_keypair(), sign.generate_keypair()
    table = {b"meter-1": dev_ok.public_key}

    async def main():
        for device_id, key, ok in [(b"meter-1", dev_ok.private_key, True),
                                   (b"meter-9", dev_bad.private_key, False),
                                   (b"meter-1", dev_bad.private_key, False),
                                   (b"meter-1", None, False)]:
            port, wrap, unwrap, spy, td = await setup(device_keys=table, device_id=device_id, signing_key=key)
            try:
                got = await device_roundtrip(port, MARKER)
                if ok:
                    assert got == MARKER
                else:
                    assert got == b""
                    await wait_for_stat(unwrap, "rejected hello")
                    await wait_for_stat(unwrap, "error: device authentication failed")
            finally:
                await td()
    run(main())


def test_oversize_and_malformed_frames_rejected():
    async def main():
        keys = kem.generate_keypair()
        unwrap = EdgeUnwrap(keys.private_key, ("127.0.0.1", 9), limits=LIMITS, allow_unauthenticated_devices=True)
        _, port = await unwrap.start("127.0.0.1", 0)
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write((edge.MAX_FRAME + 1).to_bytes(4, "big") + b"x" * 64)
            await w.drain()
            assert await read_all(r) == b""
            await wait_for_stat(unwrap, "error: bad frame")
            w.close()

            r, w = await asyncio.open_connection("127.0.0.1", port)   # garbage hello
            edge.write_frame(w, os.urandom(1200))
            await w.drain()
            assert await read_all(r) == b""
            assert unwrap.stats["rejected hello"] == 2
            w.close()
        finally:
            await unwrap.close()
    run(main())

    with pytest.raises(edge.FrameError):
        class W:
            def write(self, b):
                pass
        edge.write_frame(W(), b"x" * (edge.MAX_FRAME + 1))


def test_max_connections_and_no_clock():
    async def main():
        keys = kem.generate_keypair()
        up_srv, up_port = await echo_upstream()
        strict = EdgeUnwrap(keys.private_key, ("127.0.0.1", up_port), limits=LIMITS,
                            allow_unauthenticated_devices=True)
        lax = EdgeUnwrap(keys.private_key, ("127.0.0.1", up_port), allow_no_clock=True, limits=LIMITS,
                         allow_unauthenticated_devices=True)
        _, sp = await strict.start("127.0.0.1", 0)
        _, lp = await lax.start("127.0.0.1", 0)
        w1 = EdgeWrap(keys.public_key, ("127.0.0.1", sp), timestamp=False, limits=LIMITS)
        w2 = EdgeWrap(keys.public_key, ("127.0.0.1", lp), timestamp=False,
                      limits=EdgeLimits(max_connections=1, connect_timeout=5, idle_timeout=10))
        _, p1 = await w1.start("127.0.0.1", 0)
        _, p2 = await w2.start("127.0.0.1", 0)
        try:
            assert await device_roundtrip(p1, b"x") == b""       # unwrap requires a clock
            await wait_for_stat(strict, "error: replay")
            assert await device_roundtrip(p2, b"ok") == b"ok"    # --allow-no-clock
            # the finished connection may still be winding down: wait until its slot is free
            for _ in range(250):
                if w2.active == 0:
                    break
                await asyncio.sleep(0.02)
            assert w2.active == 0
            # second concurrent connection over the limit is refused
            r, w = await asyncio.open_connection("127.0.0.1", p2)
            w.write(b"hold")
            await w.drain()
            assert await r.readexactly(4) == b"hold"
            r2, w2_ = await asyncio.open_connection("127.0.0.1", p2)
            assert await read_all(r2) == b""
            assert w2.stats["rejected: too many connections"] == 1
            w.close()
            w2_.close()
        finally:
            for s in (w1, w2, strict, lax):
                await s.close()
            up_srv.close()
    run(main())


def test_idle_timeout():
    async def main():
        keys = kem.generate_keypair()
        up_srv, up_port = await echo_upstream()
        lim = EdgeLimits(connect_timeout=5, idle_timeout=0.3)
        unwrap = EdgeUnwrap(keys.private_key, ("127.0.0.1", up_port), limits=lim,
                            allow_unauthenticated_devices=True)
        _, up = await unwrap.start("127.0.0.1", 0)
        wrap = EdgeWrap(keys.public_key, ("127.0.0.1", up), limits=lim)
        _, wp = await wrap.start("127.0.0.1", 0)
        try:
            r, w = await asyncio.open_connection("127.0.0.1", wp)
            assert await read_all(r) == b""
            await wait_for_stat(wrap, "error: idle timeout")
            w.close()
        finally:
            await wrap.close()
            await unwrap.close()
            up_srv.close()
    run(main())


def test_cli_keygen_files_and_parser(tmp_path, capsys):
    from pqchannel import edge_cli

    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    edge_cli.add_cli(sub)

    out = tmp_path / "edge_server.json"
    a = p.parse_args(["edge", "keygen", "--out", str(out)])
    a.func(a)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    priv = edge.load_server_private(out)
    pub = edge.load_server_public(tmp_path / "edge_server.pub.json")
    assert kem.public_key_from_private(priv) == pub
    assert "private_key" not in (tmp_path / "edge_server.pub.json").read_text()
    with pytest.raises(SystemExit):
        a.func(a)                                           # refuses overwrite
    a = p.parse_args(["edge", "keygen", "--out", str(out), "--force"])
    a.func(a)
    assert edge.load_server_private(out) != priv

    devs = tmp_path / "devices.json"
    dk = tmp_path / "dev.json"
    a = p.parse_args(["edge", "device-keygen", "--out", str(dk), "--device-id", "meter-1", "--add-to", str(devs)])
    a.func(a)
    table = edge.load_devices(devs)
    assert sign.public_key_from_private(edge.load_device_key(dk)) == table[b"meter-1"]
    assert stat.S_IMODE(dk.stat().st_mode) == 0o600
    out.chmod(0o644)
    with pytest.raises(Exception):
        edge.load_server_private(out)

    a = p.parse_args(["edge", "wrap", "--server", "h:1", "--server-pub", "x", "--no-clock"])
    assert a.func is edge_cli.cmd_wrap and a.no_clock and a.listen == "127.0.0.1:1883"
    a = p.parse_args(["edge", "unwrap", "--key", "k", "--upstream", "127.0.0.1:502", "--devices", "d"])
    assert a.func is edge_cli.cmd_unwrap and a.listen == "0.0.0.0:7443"
    assert edge.parse_hostport("[::1]:80") == ("::1", 80)
    with pytest.raises(Exception):
        edge.parse_hostport("nohost")
    json.loads(devs.read_text())
    assert base64.b64decode(json.loads(devs.read_text())["meter-1"])


# --- review fixes: replay of recorded tunnels, open relay, long-lived sessions ---------------------
async def recording_upstream():
    received = []

    async def h(r, w):
        buf = b""
        while data := await r.read(65536):
            buf += data
            w.write(data)
            await w.drain()
        received.append(buf)
        w.close()

    srv = await asyncio.start_server(h, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1], received


async def record_session(unwrap_port, keys, timestamp):
    """Run one real connection through a spy and return the recorded up frames."""
    frames = []
    spy = Spy(unwrap_port, lambda d, i, f: (frames.append(f) if d == "up" else None) or [f])
    spy_port = await spy.start()
    wrap = EdgeWrap(keys.public_key, ("127.0.0.1", spy_port), timestamp=timestamp, limits=LIMITS)
    _, wp = await wrap.start("127.0.0.1", 0)
    assert await device_roundtrip(wp, MARKER) == MARKER
    await wrap.close()
    spy.srv.close()
    return frames


async def replay(port, frames):
    r, w = await asyncio.open_connection("127.0.0.1", port)
    for f in frames:
        edge.write_frame(w, f)
    await w.drain()
    got = await read_all(r)
    w.close()
    return got


def _unwrap(keys, up_port, **kw):
    kw.setdefault("limits", LIMITS)
    return EdgeUnwrap(keys.private_key, ("127.0.0.1", up_port), allow_unauthenticated_devices=True, **kw)


def test_replayed_tunnel_rejected_no_clock_same_process():
    async def main():
        keys = kem.generate_keypair()
        srv, up_port, received = await recording_upstream()
        unwrap = _unwrap(keys, up_port, allow_no_clock=True)
        _, port = await unwrap.start("127.0.0.1", 0)
        try:
            frames = await record_session(port, keys, timestamp=False)
            await wait_for_stat(unwrap, "clean close")
            assert await replay(port, frames) == b""
            await wait_for_stat(unwrap, "error: replay")
            await asyncio.sleep(0.1)
            assert received == [MARKER]          # upstream saw the data exactly once
        finally:
            await unwrap.close()
            srv.close()
    run(main())


def test_replayed_tunnel_rejected_after_restart_with_clock():
    async def main():
        keys = kem.generate_keypair()
        srv, up_port, received = await recording_upstream()
        lim = EdgeLimits(connect_timeout=5, idle_timeout=10, restart_skew=0)
        first = _unwrap(keys, up_port, limits=lim)
        _, port = await first.start("127.0.0.1", 0)
        frames = await record_session(port, keys, timestamp=True)
        await wait_for_stat(first, "clean close")
        await first.close()
        await asyncio.sleep(1.1)                 # hello timestamps have 1 s resolution
        second = _unwrap(keys, up_port, limits=lim)   # "restarted" unwrap: empty in-memory state
        _, port2 = await second.start("127.0.0.1", 0)
        try:
            assert await replay(port2, frames) == b""
            await wait_for_stat(second, "error: replay")
            await asyncio.sleep(0.1)
            assert received == [MARKER]
        finally:
            await second.close()
            srv.close()
    run(main())


def test_replay_cache_file_survives_restart_no_clock(tmp_path):
    cache = tmp_path / "replay.ids"

    async def main():
        keys = kem.generate_keypair()
        srv, up_port, received = await recording_upstream()
        first = _unwrap(keys, up_port, allow_no_clock=True, replay_cache=cache)
        _, port = await first.start("127.0.0.1", 0)
        frames = await record_session(port, keys, timestamp=False)
        await wait_for_stat(first, "clean close")
        await first.close()
        second = _unwrap(keys, up_port, allow_no_clock=True, replay_cache=cache)
        _, port2 = await second.start("127.0.0.1", 0)
        try:
            assert await replay(port2, frames) == b""
            await wait_for_stat(second, "error: replay")
            await asyncio.sleep(0.1)
            assert received == [MARKER]
        finally:
            await second.close()
            srv.close()
    run(main())
    assert len(cache.read_text().split()) == 1


def test_replay_cache_is_bounded_and_compacted(tmp_path):
    cache = tmp_path / "ids"
    c = edge._ReplayCache(3, cache)
    for i in range(5):
        c.add(bytes([i]) * 8)
    with pytest.raises(edge.ReplayError):
        c.add(bytes([4]) * 8)
    assert len(c) == 3 and bytes([0]) * 8 not in c
    c.close()
    with open(cache, "a") as f:
        f.write("zz-torn")
    c2 = edge._ReplayCache(3, cache)
    assert len(c2) == 3 and bytes([4]) * 8 in c2
    c2.close()
    assert len(cache.read_text().split()) == 3


def test_unwrap_requires_device_keys_unless_explicitly_allowed(tmp_path, capsys):
    from pqchannel import edge_cli
    from pqchannel.errors import ConfigurationError

    keys = kem.generate_keypair()
    with pytest.raises(ConfigurationError):
        EdgeUnwrap(keys.private_key, ("127.0.0.1", 1))
    p = argparse.ArgumentParser()
    edge_cli.add_cli(p.add_subparsers(dest="cmd", required=True))
    a = p.parse_args(["edge", "unwrap", "--key", "k", "--upstream", "127.0.0.1:1"])
    with pytest.raises(SystemExit) as e:
        a.func(a)
    assert "--devices" in str(e.value)
    a = p.parse_args(["edge", "unwrap", "--key", str(tmp_path / "missing.json"), "--upstream", "127.0.0.1:1",
                      "--allow-unauthenticated-devices"])
    with pytest.raises(SystemExit):
        a.func(a)                                   # gets past the check, fails on the missing key
    assert "WARNING" in capsys.readouterr().err


def test_long_lived_active_tunnel_survives_short_idle_timeout():
    """Down-only traffic for several idle periods; the session table must not drop the session."""
    async def ticker(r, w):
        for _ in range(12):
            w.write(b"t")
            await w.drain()
            await asyncio.sleep(0.1)
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
        w.close()

    async def main():
        keys = kem.generate_keypair()
        srv = await asyncio.start_server(ticker, "127.0.0.1", 0)
        lim = EdgeLimits(connect_timeout=5, idle_timeout=0.3)
        unwrap = _unwrap(keys, srv.sockets[0].getsockname()[1], limits=lim)
        _, up = await unwrap.start("127.0.0.1", 0)
        wrap = EdgeWrap(keys.public_key, ("127.0.0.1", up), limits=lim)
        _, wp = await wrap.start("127.0.0.1", 0)
        try:
            r, w = await asyncio.open_connection("127.0.0.1", wp)
            assert await r.readexactly(12) == b"t" * 12      # ~1.2 s, device silent
            assert len(unwrap._sessions) == 1
            w.write(b"still here")
            w.write_eof()
            assert await r.read(-1) == b"still here"
            w.close()
            await wait_for_stat(unwrap, "clean close")
            assert not [k for k in unwrap.stats if k.startswith("error")]
        finally:
            await wrap.close()
            await unwrap.close()
            srv.close()
    run(main())


def test_hello_timestamp_offset_matches_session_wire_format():
    """The start-time replay check reads the hello timestamp; it must follow the session layout."""
    import time as _t

    from pqchannel import kem as _kem
    from pqchannel import session as _s

    keys = _kem.generate_keypair()
    for ts in (1_700_000_000, int(_t.time())):
        _, hello = _s.DeviceSession.connect(keys.public_key, device_id=b"plc-7", timestamp=ts)
        t_end = _s._HELLO_FIXED - 1
        assert int.from_bytes(hello[t_end - 8:t_end], "big") == ts
