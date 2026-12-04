# Lab helper: forward 0.0.0.0:8090 -> 192.168.41.1:8090 so the host browser can reach the lab panel.
import asyncio


async def pipe(r, w):
    try:
        while True:
            d = await r.read(65536)
            if not d:
                break
            w.write(d)
            await w.drain()
    except Exception:
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def handle(cr, cw):
    try:
        ur, uw = await asyncio.open_connection("192.168.41.1", 8090)
    except Exception:
        cw.close()
        return
    await asyncio.gather(pipe(cr, uw), pipe(ur, cw))


async def main():
    s = await asyncio.start_server(handle, "0.0.0.0", 8090)
    async with s:
        await s.serve_forever()


asyncio.run(main())
