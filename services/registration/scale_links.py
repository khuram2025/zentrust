"""Isolated reverse transport test. No production registration or public sockets."""
import asyncio
import time
from h2link import WIDTH,Link


async def exercise(count):
    async def echo(stream):
        async for data in stream:
            await stream.send_bytes(data)

    links=[]
    readers=[]
    sessions=[]
    async def pump(queue, link):
        while True:
            await link.receive(await queue.get())
    start=time.monotonic()
    try:
        for base in range(0,count,WIDTH):
            upstream=asyncio.Queue(128)
            downstream=asyncio.Queue(128)
            server=Link(downstream.put,False,echo)
            client=Link(upstream.put,True)
            links.extend([client,server])
            await client.start()
            await server.start()
            readers.extend([asyncio.create_task(pump(upstream,server)),asyncio.create_task(pump(downstream,client))])
            for _ in range(min(WIDTH,count-base)):
                sessions.append(await client.open())
        async def probe(i,stream):
            payload=i.to_bytes(8,"big")+bytes([i%251])*96
            await stream.send_bytes(payload)
            if await anext(stream)!=payload:
                raise RuntimeError("unexpected reply on multiplexed stream")
        await asyncio.wait_for(asyncio.gather(*(probe(i,s) for i,s in enumerate(sessions))),90)
        print(count,"concurrent simulated sessions",len(links)//2,"links",round(time.monotonic()-start,2),"seconds",flush=True)
    finally:
        for reader in readers:
            reader.cancel()
        await asyncio.gather(*readers,return_exceptions=True)
        await asyncio.gather(*(link.stop() for link in links))

async def main():
    for count in (100,500,1000,5000):
        await exercise(count)

if __name__=="__main__":
    asyncio.run(main())
