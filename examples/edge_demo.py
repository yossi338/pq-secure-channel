"""
Edge box demo: protect a legacy TCP device without touching its firmware.

    PYTHONPATH=src python examples/edge_demo.py

Runs everything in one process on localhost:

    legacy device --plain--> wrap ==[spy: untrusted network]==> unwrap --plain--> echo upstream

and shows that the spy in the middle saw only ciphertext. In production, wrap runs on a small box
next to the device and unwrap next to the backend (see docs/EDGE.md and `pqchannel edge --help`).
"""
import asyncio

from pqchannel import kem
from pqchannel.edge import EdgeUnwrap, EdgeWrap, read_frame, write_frame
from pqchannel.session import MESSAGE_OVERHEAD

SECRET = b"MQTT CONNECT user=plant7 password=hunter2 / temp=71.3C"


async def main():
    keys = kem.generate_keypair()            # `pqchannel edge keygen` in real deployments
    seen = bytearray()

    async def echo(r, w):                    # stands in for the MQTT broker / Modbus server
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
        w.close()

    upstream = await asyncio.start_server(echo, "127.0.0.1", 0)
    up_port = upstream.sockets[0].getsockname()[1]

    unwrap = EdgeUnwrap(keys.private_key, ("127.0.0.1", up_port),
                        allow_unauthenticated_devices=True)   # demo only: use device keys in production
    _, unwrap_port = await unwrap.start("127.0.0.1", 0)

    async def spy(r, w):                     # the untrusted network: records every frame it relays
        tr, tw = await asyncio.open_connection("127.0.0.1", unwrap_port)

        async def pipe(src, dst):
            while (f := await read_frame(src)) is not None:
                seen.extend(f)
                write_frame(dst, f)
                await dst.drain()
            dst.close()
        await asyncio.gather(pipe(r, tw), pipe(tr, w), return_exceptions=True)

    middle = await asyncio.start_server(spy, "127.0.0.1", 0)
    mid_port = middle.sockets[0].getsockname()[1]

    wrap = EdgeWrap(keys.public_key, ("127.0.0.1", mid_port), device_id=b"plc-7")
    _, wrap_port = await wrap.start("127.0.0.1", 0)

    # the legacy device: plain TCP to what it thinks is its broker
    r, w = await asyncio.open_connection("127.0.0.1", wrap_port)
    w.write(SECRET)
    w.write_eof()
    reply = await r.read(-1)
    w.close()
    await asyncio.sleep(0.1)

    print(f"device sent      : {len(SECRET)} B plaintext")
    print(f"device got back  : {reply == SECRET and 'identical bytes' or 'MISMATCH'}")
    print(f"middle relayed   : {len(seen)} B (hello + frames, {MESSAGE_OVERHEAD} B overhead per frame)")
    print(f"plaintext in middle? {'YES (bug!)' if b'hunter2' in seen or SECRET in seen else 'no - only ciphertext'}")
    print(f"unwrap stats     : {dict(unwrap.stats)}")

    await wrap.close()
    await unwrap.close()
    middle.close()
    upstream.close()
    assert reply == SECRET and b"hunter2" not in seen


if __name__ == "__main__":
    asyncio.run(main())
